package websock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
)

type frame struct {
	head byte // with its flags
	data string
}

// wire writes frames as a program would, masked as those of an app are.
func wire(masked bool, fs ...frame) []byte {
	var out []byte
	for _, f := range fs {
		var m byte
		if masked {
			m = 0x80
		}
		out = append(out, f.head)
		switch n := len(f.data); {
		case n < 126:
			out = append(out, m|byte(n))
		case n < 1<<16:
			out = binary.BigEndian.AppendUint16(append(out, m|126), uint16(n))
		default:
			out = binary.BigEndian.AppendUint64(append(out, m|127), uint64(n))
		}
		if !masked {
			out = append(out, f.data...)
			continue
		}
		key := [4]byte{1, 0x55, 0xfe, 9}
		out = append(out, key[:]...)
		for i := range len(f.data) {
			out = append(out, f.data[i]^key[i&3])
		}
	}
	return out
}

// read is what the receiver makes of it: whole messages, and what stands in
// between.
func read(t *testing.T, masked bool, b []byte) []string {
	t.Helper()
	var out []string
	now, open := "", false
	for len(b) > 0 {
		h, n := b[0], int(b[1]&0x7f)
		if (b[1]&0x80 != 0) != masked {
			t.Fatal("wrong mask bit")
		}
		b = b[2:]
		switch n {
		case 126:
			n, b = int(binary.BigEndian.Uint16(b)), b[2:]
		case 127:
			n, b = int(binary.BigEndian.Uint64(b)), b[8:]
		}
		var key [4]byte
		if masked {
			copy(key[:], b)
			b = b[4:]
		}
		p := bytes.Clone(b[:n])
		b = b[n:]
		for i := range p {
			p[i] ^= key[i&3]
		}
		switch kind := h & 0x0f; {
		case kind >= 8:
			out = append(out, fmt.Sprintf("%d %s", kind, p))
			continue
		case (kind == 0) != open:
			t.Fatal("a frame out of its place")
		case kind != 0:
			now = fmt.Sprintf("%d ", kind)
		}
		now += string(p)
		if open = h&0x80 == 0; !open {
			out = append(out, now)
		}
	}
	return out
}

type handler struct {
	mode  Mode
	edit  func(string, bool) (string, bool)
	piece strings.Builder
	seen  []string
	size  int
}

func (h *handler) Mode(byte) Mode        { return h.mode }
func (h *handler) Size(n int, last bool) { h.size += n }
func (h *handler) Piece(kind byte, p []byte, last bool) {
	if kind == Close {
		h.seen = append(h.seen, "bye "+string(p[min(2, len(p)):]))
		return
	}
	if h.piece.Write(p); last {
		h.seen = append(h.seen, h.piece.String())
		h.piece.Reset()
	}
}
func (h *handler) Edit(kind byte, p []byte, cut bool) ([]byte, bool) {
	h.seen = append(h.seen, string(p))
	out, drop := h.edit(string(p), cut)
	return []byte(out), drop
}

// pass sends b through a stream in pieces of every size.
func pass(t *testing.T, h *handler, most int, b []byte, piece int) ([]byte, error) {
	t.Helper()
	s := stream{h: h, most: most}
	var out []byte
	for len(b) > 0 {
		n := piece
		if n == 0 {
			n = 1 + rand.IntN(40)
		}
		n = min(n, len(b))
		was := bytes.Clone(b[:n])
		o, err := s.feed(b[:n])
		if !bytes.Equal(was, b[:n]) {
			t.Fatal("it changed what it was given")
		}
		out = append(out, o...)
		if err != nil {
			return out, err
		}
		b = b[n:]
	}
	return out, nil
}

func TestMessages(t *testing.T) {
	long := strings.Repeat("0123456789", 7000)
	mid := strings.Repeat("m", 300)
	frames := []frame{{0x81, "hello"}, {0x01, "a sp"}, {0x89, "ping"}, {0x00, ""}, {0x00, "lit "}, {0x8a, ""}, {0x80, "one"},
		{0x82, "\x00\x01"}, {0x81, ""}, {0x81, mid}, {0x81, long}, {0x01, "x"}, {0x80, ""}, {0x88, "\x03\xe8bye"}}
	for _, masked := range []bool{true, false} {
		in := wire(masked, frames...)
		for _, piece := range []int{1, 2, 7, 0, 0, 0, 5000, len(in)} {
			h := &handler{}
			if out, err := pass(t, h, 100, in, piece); err != nil || !bytes.Equal(out, in) || len(h.seen) != 1 {
				t.Fatalf("pass: %v %d", err, len(h.seen))
			}
			h = &handler{mode: Watch}
			out, err := pass(t, h, 100, in, piece)
			want := []string{"hello", "a split one", "\x00\x01", "", mid, long, "x", "bye bye"}
			if err != nil || !bytes.Equal(out, in) || strings.Join(h.seen, "|") != strings.Join(want, "|") {
				t.Fatalf("watch: %v %.80q", err, h.seen)
			}
			if size := 5 + 11 + 2 + 300 + len(long) + 1; h.size != size {
				t.Fatalf("size %d, want %d", h.size, size)
			}
			// Held: one is dropped, one grows, one is too long to be seen whole.
			h = &handler{mode: Hold, edit: func(s string, cut bool) (string, bool) {
				if cut != (len(s) == 400) {
					t.Errorf("%d bytes, cut %v", len(s), cut)
				}
				if s == "hello" {
					return "", true
				}
				return "<" + s + ">" + strings.Repeat("+", len(s)), false
			}}
			out, err = pass(t, h, 400, in, piece)
			if err != nil {
				t.Fatal(err)
			}
			got := read(t, masked, out)
			want = []string{"9 ping", "10 ", "1 <a split one>+++++++++++", "2 <\x00\x01>++", "1 <>", "1 <" + mid + ">" + strings.Repeat("+", 300),
				"1 <" + long[:400] + ">" + strings.Repeat("+", 400) + long[400:], "1 <x>+", "8 \x03\xe8bye"}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Fatalf("held, %d at a time: %.200q", piece, got)
			}
			// A long one that is dropped is dropped to its end.
			h = &handler{mode: Hold, edit: func(s string, cut bool) (string, bool) { return s, cut }}
			out, _ = pass(t, h, 400, in, piece)
			if got := read(t, masked, out); len(got) != 9 || got[7] != "1 x" {
				t.Fatalf("dropped: %.200q", got)
			}
		}
	}
	// Exactly as long as what is held is all of it.
	h := &handler{mode: Hold, edit: func(s string, cut bool) (string, bool) { return s, cut }}
	if out, _ := pass(t, h, 5, wire(true, frame{0x01, "hel"}, frame{0x80, "lo"}, frame{0x01, "hello"}, frame{0x80, ""}), 3); len(read(t, true, out)) != 2 {
		t.Error("taken for longer than it is")
	}
}

func TestBrokenFrames(t *testing.T) {
	for name, bad := range map[string][]byte{
		"compressed":            wire(true, frame{0xc1, "x"}),
		"a kind there is not":   wire(true, frame{0x83, "x"}),
		"nothing to go on with": wire(true, frame{0x80, "x"}),
		"split ping":            wire(true, frame{0x09, "x"}),
		"long ping":             wire(true, frame{0x89, strings.Repeat("x", 126)}),
		"new one in the middle": wire(true, frame{0x01, "x"}, frame{0x81, "y"}),
		"length":                {0x81, 0x7f, 0xff, 0, 0, 0, 0, 0, 0, 0},
	} {
		in := append(append(wire(true, frame{0x81, "fine"}), bad...), "and so on"...)
		for _, piece := range []int{1, 5, len(in)} {
			for _, mode := range []Mode{Pass, Watch} {
				if out, err := pass(t, &handler{mode: mode}, 100, in, piece); err != nil || !bytes.Equal(out, in) {
					t.Errorf("%s: %v, %x is not %x", name, err, out, in)
				}
			}
			h := &handler{mode: Hold, edit: func(s string, _ bool) (string, bool) { return s, false }}
			if _, err := pass(t, h, 100, in, piece); !errors.Is(err, ErrProtocol) {
				t.Errorf("%s: got past: %v", name, err)
			}
		}
	}
}

type pipe struct {
	io.Reader
	bytes.Buffer
}

func (p *pipe) Read(b []byte) (int, error) { return p.Reader.Read(b) }
func (p *pipe) Close() error               { return nil }

func TestConn(t *testing.T) {
	double := &handler{mode: Hold, edit: func(s string, _ bool) (string, bool) { return s + s, s == "no" }}
	site := &pipe{Reader: bytes.NewReader(wire(false, frame{0x81, strings.Repeat("ab", 50)}, frame{0x81, "no"}, frame{0x81, "end"}))}
	c := Wrap(site, double, double, 1000)
	got, err := io.ReadAll(iotestSmall{c})
	if m := read(t, false, got); err != nil || len(m) != 2 || m[0] != "1 "+strings.Repeat("ab", 100) || m[1] != "1 endend" {
		t.Errorf("%v %q", err, m)
	}
	in := wire(true, frame{0x81, "up"}, frame{0x81, "no"})
	if n, err := c.Write(in); n != len(in) || err != nil {
		t.Error(n, err)
	}
	if m := read(t, true, site.Bytes()); len(m) != 1 || m[0] != "1 upup" {
		t.Errorf("%q", m)
	}
}

type iotestSmall struct{ r io.Reader }

func (s iotestSmall) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), 7)]) }

func TestHandshake(t *testing.T) {
	h := http.Header{"Upgrade": {"WebSocket"}, "Sec-Websocket-Extensions": {"permessage-deflate"}}
	r := &http.Response{StatusCode: 101, Header: h}
	if !Is(r) || len(h) != 1 {
		t.Errorf("an extension that was not offered is passed on: %v", h)
	}
	h.Set("Sec-WebSocket-Extensions", "x")
	if !Offer(h) || len(h) != 1 || Offer(http.Header{"Upgrade": {"h2c"}}) {
		t.Errorf("%v", h)
	}
	if r.StatusCode = 200; Is(r) {
		t.Error("200 opens none")
	}
}

// A rule that comes after something that is no frame ends the connection.
func TestRuleAfterBrokenFrame(t *testing.T) {
	h := &handler{mode: Pass}
	s := stream{h: h, most: 100}
	bad := []byte{0xf1, 1, 'x'}
	for range 2 {
		if out, err := s.feed(bad); err != nil || !bytes.Equal(out, bad) {
			t.Fatalf("%x %v", out, err)
		}
	}
	h.mode = Hold
	if out, err := s.feed([]byte{0x81, 1, 'x'}); err != ErrProtocol || len(out) > 0 {
		t.Errorf("%x %v", out, err)
	}
}

// What messages being held take is given back, and is not without a limit.
func TestHeldRoom(t *testing.T) {
	whole := func() *handler {
		return &handler{mode: Hold, edit: func(p string, _ bool) (string, bool) { return p, false }}
	}
	start := append([]byte{0x81, 127}, 0, 0, 0, 0, 0, 4, 0, 0) // 256 KB
	site := &pipe{Reader: bytes.NewReader(nil)}
	c := Wrap(site, whole(), whole(), 256<<10)
	if _, err := c.Write(append(start, make([]byte, 200<<10)...)); err != nil || site.Len() > 0 || heldAll.Load() < 200<<10 {
		t.Fatalf("%v, %d on, %d held", err, site.Len(), heldAll.Load())
	}
	c.Close()
	if n := heldAll.Load(); n != 0 {
		t.Errorf("%d still held", n)
	}
	heldAll.Store(heldRoom + 1)
	defer heldAll.Store(0)
	c = Wrap(site, whole(), whole(), 256<<10)
	if _, err := c.Write(append(start, make([]byte, 200<<10)...)); err != nil || site.Len() < 200<<10 {
		t.Errorf("%v, %d on", err, site.Len())
	}
	if n := heldAll.Load(); n != heldRoom+1 {
		t.Errorf("%d too many", n-heldRoom-1)
	}
}

func FuzzFeed(f *testing.F) {
	f.Add(wire(true, frame{0x01, "abc"}, frame{0x89, ""}, frame{0x80, "def"}), 3)
	f.Fuzz(func(t *testing.T, in []byte, piece int) {
		if piece < 0 {
			piece = -piece
		}
		piece = piece%64 + 1
		if out, err := pass(t, &handler{mode: Watch}, 16, in, piece); err != nil || len(out) > len(in) || !bytes.Equal(out, in[:len(out)]) || len(in)-len(out) > 14 {
			t.Fatalf("%v %x %x", err, in, out)
		}
		_, _ = pass(t, &handler{mode: Hold, edit: func(s string, _ bool) (string, bool) { return s + "!", false }}, 16, in, piece)
	})
}
