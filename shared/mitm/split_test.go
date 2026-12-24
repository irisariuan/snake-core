package mitm

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestOwnKeyID(t *testing.T) {
	f := &Front{}
	for i := range 256 {
		if i != 200 {
			f.cfgs = append(f.cfgs, echConfig{id: byte(i)})
		}
	}
	if k, err := NewOwnKey("a.example", f); err != nil || k.ID() != 200 {
		t.Fatalf("%v", err)
	}
	f.cfgs = append(f.cfgs, echConfig{id: 200})
	if _, err := NewOwnKey("a.example", f); err == nil {
		t.Fatal("made one with an id that is the site's")
	}
}

// ownHello is an app's hello for a site, made with a key of Snake's.
func ownHello(t *testing.T) (*OwnKey, []byte) {
	t.Helper()
	k, err := NewOwnKey("front.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	go tls.Client(a, &tls.Config{ServerName: "site.example", EncryptedClientHelloConfigList: listOf(k.cfg)}).Handshake()
	h, _ := ReadHidden(b)
	if h == nil || h.ID != k.ID() || h.Early {
		t.Fatal("not read")
	}
	return k, h.msg
}

func readHidden(b []byte) *Hidden {
	a, c := net.Pipe()
	defer c.Close()
	go func() { a.Write(b); a.Close() }()
	h, _ := ReadHidden(c)
	return h
}

func TestReadHidden(t *testing.T) {
	k, msg := ownHello(t)
	h := readHidden(record(msg, 1))
	if h == nil {
		t.Fatal("not read")
	}
	if in, err := k.Open(h); err != nil || in.ServerName != "site.example" {
		t.Fatalf("%+v %v", in, err)
	}
	other, _ := NewOwnKey("front.example", nil)
	other.id = k.id
	if _, err := other.Open(h); err == nil {
		t.Fatal("opened with another key")
	}
	// An extension that comes twice.
	for _, typ := range []uint16{extSNI, extECH, 77} {
		p, err := parseHello(msg[4:])
		if err != nil {
			t.Fatal(err)
		}
		p.exts = append(p.exts, ext{typ, nil}, ext{typ, nil})
		twice, err := p.message()
		if err != nil {
			t.Fatal(err)
		}
		if readHidden(record(twice, 1)) != nil {
			t.Fatalf("extension %d twice", typ)
		}
	}
	// Any damage is an error, never a panic.
	for i := range msg {
		for _, x := range []byte{1, 0x80, 0xff} {
			b := bytes.Clone(msg)
			b[i] ^= x
			if h := readHidden(record(b, 1)); h != nil {
				if in, err := k.Open(h); err == nil && i > 5 {
					t.Fatalf("byte %d changed: %+v", i, in)
				}
			}
		}
	}
}

// What is not a ServerHello is not kept.
func TestRecordsBounded(t *testing.T) {
	ccs := []byte{recordCCS, 3, 3, 0, 1, 1}
	for name, b := range map[string][]byte{
		"many":            bytes.Repeat(ccs, 3),
		"long":            append([]byte{recordCCS, 3, 3, 0, 200}, make([]byte, 200)...),
		"empty handshake": {recordHandshake, 3, 3, 0, 0},
		"alert":           {recordAlert, 3, 3, 0, 2, 2, 40},
		"data":            {23, 3, 3, 0, 1, 1},
	} {
		if _, err := (&records{r: io.MultiReader(bytes.NewReader(b), blocked{}), keep: true}).message(); err != errBad {
			t.Errorf("%s: %v", name, err)
		}
	}
	ok := append(bytes.Clone(ccs), record(message(msgServerHello, []byte("x")), 3)...)
	if m, err := (&records{r: bytes.NewReader(ok), keep: true}).message(); err != nil || string(m[4:]) != "x" {
		t.Fatalf("%q %v", m, err)
	}
}

type blocked struct{}

func (blocked) Read([]byte) (int, error) { time.Sleep(time.Second); return 0, io.ErrUnexpectedEOF }

// A configuration with an extension that has to be understood is left out.
func TestMandatoryExtension(t *testing.T) {
	plain := listOf(ownConfig(t, 1, nil), ownConfig(t, 2, []byte{0x80, 1, 0, 0}), ownConfig(t, 3, []byte{0, 1, 0, 0}))
	l, err := parseList(plain)
	if err != nil || len(l) != 2 || l[0].id != 1 || l[1].id != 3 {
		t.Fatalf("%+v %v", l, err)
	}
}

func ownConfig(t *testing.T, id byte, exts []byte) []byte {
	t.Helper()
	c, err := newConfig(id, make([]byte, 32), "front.example")
	if err != nil {
		t.Fatal(err)
	}
	c = append(append(c[:len(c)-2], 0, byte(len(exts))), exts...)
	c[2], c[3] = byte((len(c)-4)>>8), byte(len(c)-4)
	return c
}

// A list that Snake cannot use tells nothing, and nobody is asked with it.
func TestOwnNameOfNoUse(t *testing.T) {
	c := ownConfig(t, 1, nil)
	other := append([]byte(nil), c...)
	other[5], other[6] = 0x7f, 0xff // a key of an unknown kind
	for _, list := range [][]byte{nil, {1}, listOf(other)} {
		if own, err := OwnName(t.Context(), nil, "a.example", list, nil); own || err != nil {
			t.Errorf("%x: %v %v", list, own, err)
		}
	}
}
