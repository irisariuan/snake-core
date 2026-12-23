package sni

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sni/snitest"
)

func TestConnections(t *testing.T) {
	hello := snitest.Hello(snitest.Name("www.example.com"))
	var quic []byte
	for k, d := range realInitials(t) {
		if strings.HasPrefix(k, "v1") {
			quic = d
		}
	}
	udp := func(c net.Conn) (string, net.Conn) {
		name, begins, c := UDP(c, make([]byte, 65535))
		if begins != (name != "") {
			t.Errorf("begins a connection: %v, for %q", begins, name)
		}
		return name, c
	}
	for _, c := range []struct {
		what  string
		read  func(net.Conn) (string, net.Conn)
		parts [][]byte
		name  string
	}{
		{"TLS in pieces", TCP, [][]byte{hello[:7], hello[7:60], hello[60:]}, "www.example.com"},
		{"not TLS", TCP, [][]byte{[]byte("GET / HTTP/1.1\r\n")}, ""},
		{"silent", TCP, nil, ""},
		{"QUIC", udp, [][]byte{quic}, "www.netflix.com"},
		{"not QUIC", udp, [][]byte{[]byte("hello")}, ""},
	} {
		a, b := net.Pipe()
		go func() {
			for _, p := range c.parts {
				a.Write(p)
			}
			time.Sleep(maxWait + 100*time.Millisecond)
			a.Write([]byte("later"))
			a.Close()
		}()
		name, in := c.read(b)
		if name != c.name {
			t.Errorf("%s: %q", c.what, name)
		}
		want := string(bytes.Join(c.parts, nil)) + "later"
		var got []byte
		var err error
		for one := make([]byte, 2048); err == nil; { // a datagram is read whole
			var n int
			n, err = in.Read(one)
			got = append(got, one[:n]...)
		}
		if string(got) != want || err != io.EOF {
			t.Errorf("%s: %d bytes of %d, %v", c.what, len(got), len(want), err)
		}
		in.Close()
	}
}

func TestParseRealHello(t *testing.T) {
	b := snitest.Real(t, "WWW.Netflix.com")
	h, err := ParseHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.ServerName != "www.netflix.com" || h.ECH {
		t.Fatalf("got %+v", h)
	}
	// Every strict prefix asks for more data.
	for i := 0; i < len(b); i += 7 {
		if _, err := ParseHello(b[:i]); err != ErrNeedMore {
			t.Fatalf("prefix %d: %v", i, err)
		}
	}
}

func TestParseFragmentedHello(t *testing.T) {
	one := snitest.Hello(snitest.Name("api.example.com"))
	hs := one[5:]
	// Split the handshake message over three records.
	var b []byte
	for _, part := range [][]byte{hs[:3], hs[3:20], hs[20:]} {
		b = append(b, 0x16, 3, 1, byte(len(part)>>8), byte(len(part)))
		b = append(b, part...)
	}
	h, err := ParseHello(b)
	if err != nil || h.ServerName != "api.example.com" {
		t.Fatalf("got %+v %v", h, err)
	}
}

func TestParseHelloVariants(t *testing.T) {
	ech := []byte{0xfe, 0x0d, 0, 1, 0}
	h, err := ParseHello(snitest.Hello(snitest.Name("cloudflare-ech.com"), ech))
	if err != nil || !h.ECH || h.ServerName != "cloudflare-ech.com" {
		t.Fatalf("ech: %+v %v", h, err)
	}
	h, err = ParseHello(snitest.Hello())
	if err != nil || h.ServerName != "" {
		t.Fatalf("no sni: %+v %v", h, err)
	}
	if h, _ := ParseHello(snitest.Hello(snitest.Name("bad name\n.com"))); h.ServerName != "" {
		t.Fatalf("invalid name accepted: %q", h.ServerName)
	}
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), {0x16, 3, 1, 0, 4, 2, 0, 0, 0}, {0x17, 3, 3, 0, 1, 0}} {
		if _, err := ParseHello(b); err != ErrNotTLS {
			t.Errorf("%q: %v, want not TLS", b, err)
		}
	}
	// Truncated extensions are rejected, not read out of bounds.
	b := snitest.Hello(snitest.Name("example.com"))
	b[len(b)-len(snitest.Name("example.com"))+2] = 0xff // extension length past the end
	if _, err := ParseHello(b); err != ErrNotTLS {
		t.Errorf("corrupt extension: %v", err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9001 appendix A and RFC 9369 appendix A.
func TestQUICInitialSecrets(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	for _, c := range []struct {
		v           *quicVersion
		key, iv, hp string
	}{
		{quicV1, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{quicV2, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
	} {
		key, iv, hp, err := clientInitialSecrets(c.v, dcid)
		if err != nil || hex.EncodeToString(key) != c.key || hex.EncodeToString(iv) != c.iv || hex.EncodeToString(hp) != c.hp {
			t.Errorf("%s: key %x iv %x hp %x %v", c.v.key, key, iv, hp, err)
		}
	}
	// Header protection mask of the RFC 9001 A.2 client Initial.
	block, _ := aes.NewCipher(unhex(t, "9f50449e04a0e810283a1e9933adedd2"))
	var mask [16]byte
	block.Encrypt(mask[:], unhex(t, "d1b1c98dd7689fb8ec11d242b123dc9b"))
	if hex.EncodeToString(mask[:5]) != "437b9aec36" {
		t.Errorf("mask %x", mask[:5])
	}
}

func TestVarint(t *testing.T) {
	for _, c := range []struct {
		in   string
		v    uint64
		n    int
		fail bool
	}{
		{"25", 37, 1, false}, {"7bbd", 15293, 2, false}, {"9d7f3e7d", 494878333, 4, false},
		{"c2197c5eff14e88c", 151288809941952652, 8, false}, {"7b", 0, 0, true},
	} {
		v, n := varint(unhex(t, c.in))
		if v != c.v || n != c.n {
			t.Errorf("%s: %d %d", c.in, v, n)
		}
	}
}

// realInitials are client Initial datagrams of a real QUIC stack.
func realInitials(t *testing.T) map[string][]byte {
	t.Helper()
	f, err := os.Open("testdata/quic_initials.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string][]byte{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 4 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		out[fs[0]+" "+fs[1]] = unhex(t, fs[3])
	}
	return out
}

func TestQUICRealInitials(t *testing.T) {
	got := 0
	for k, d := range realInitials(t) {
		pkts, err := ParseDatagram(d)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		var s CryptoStream
		for _, p := range pkts {
			if err := s.Add(p); err != nil {
				t.Fatal(err)
			}
		}
		h, err := s.Hello()
		if want := strings.Fields(k)[1]; err != nil || h.ServerName != want || h.ECH {
			t.Errorf("%s: %+v %v", k, h, err)
		}
		got++
		// Any change to the protected packet is detected. (aioquic pads
		// the datagram after the packet, so change a byte inside it.)
		bad := append([]byte(nil), d...)
		bad[300] ^= 1
		if _, err := ParseDatagram(bad); err == nil {
			t.Errorf("%s: corrupted packet accepted", k)
		}
	}
	if got != 2 {
		t.Fatalf("%d fixtures", got)
	}
}

func TestQUICSplitHello(t *testing.T) {
	hello := snitest.RealQUIC(t, "Play.Example.TV")
	if len(hello) < 1200 {
		t.Logf("ClientHello is %d bytes (no post-quantum key share?)", len(hello))
	}
	rnd := rand.New(rand.NewSource(1))
	for _, v := range []snitest.Version{snitest.V1, snitest.V2, snitest.Draft29} {
		dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		pkts := snitest.Split(v, dcid, hello, 700, rnd)
		if len(pkts) < 2 {
			t.Fatalf("%d packets", len(pkts))
		}
		// Delivered in reverse order: the stream is complete only with all.
		var s CryptoStream
		for i := len(pkts) - 1; i >= 0; i-- {
			ps, err := ParseDatagram(pkts[i])
			if err != nil {
				t.Fatalf("%x packet %d: %v", v.Number, i, err)
			}
			for _, p := range ps {
				_ = s.Add(p)
			}
			h, err := s.Hello()
			if i > 0 && err != ErrNeedMore {
				t.Fatalf("%x: complete after packet %d: %+v %v", v.Number, i, h, err)
			}
			if i == 0 && (err != nil || h.ServerName != "play.example.tv") {
				t.Fatalf("%x: %+v %v", v.Number, h, err)
			}
		}
	}
}

func TestQUICPartialHello(t *testing.T) {
	// SNI first, then a big extension that is cut off.
	big := append([]byte{0x00, 0x15, 0x05, 0x00}, make([]byte, 0x500)...)
	msg := snitest.Message(snitest.Name("a.example.com"), big)
	var s CryptoStream
	_ = s.add([]cryptoFrag{{0, msg[:200]}})
	if _, err := s.Hello(); err != ErrNeedMore {
		t.Fatal(err)
	}
	if h := s.PartialHello(); h.ServerName != "a.example.com" {
		t.Fatalf("%+v", h)
	}
	// Server name extension itself cut off: nothing.
	var s2 CryptoStream
	_ = s2.add([]cryptoFrag{{0, msg[:50]}})
	if h := s2.PartialHello(); h.ServerName != "" {
		t.Fatalf("%+v", h)
	}
}

func TestQUICNotInitial(t *testing.T) {
	d := realInitials(t)["v1 www.netflix.com"]
	unknown := append([]byte(nil), d...)
	binary.BigEndian.PutUint32(unknown[1:5], 0x1a2a3a4a) // reserved (greased) version
	for name, b := range map[string][]byte{
		"short header":    {0x40, 1, 2, 3, 4, 5, 6, 7, 8},
		"unknown version": unknown,
		"too short":       d[:30],
		"empty":           nil,
		"dns":             make([]byte, 40),
	} {
		if _, err := ParseDatagram(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Frames that may not appear in a client Initial.
	if _, err := cryptoFrames([]byte{0x06, 0, 2, 'h', 'i', 0x08, 0}); err == nil {
		t.Error("STREAM frame accepted")
	}
	if fs, err := cryptoFrames([]byte{0x02, 5, 0, 1, 0, 1, 1, 0x00, 0x06, 0x02, 1, 'x'}); err != nil || len(fs) != 1 || fs[0].off != 2 {
		t.Errorf("ACK + CRYPTO: %+v %v", fs, err)
	}
	// A CRYPTO frame past what a ClientHello may use.
	var s CryptoStream
	if err := s.add([]cryptoFrag{{MaxHello, []byte{1}}}); err == nil {
		t.Error("offset past MaxHello accepted")
	}
}
