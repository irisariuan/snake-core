package main

// Snake's own ECH key, opening a hello made for it, and sealing the inner
// hello again for the real site (RFC 9849; "split mode" seen from both sides).

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/cryptobyte"
)

const extECH, extOuter, extSNI = 0xfe0d, 0xfd00, 0

type echConfig struct {
	raw        []byte // with version and length
	id         byte
	kem        uint16
	pub        []byte
	suites     [][2]uint16
	maxName    byte
	publicName string
}

func parseList(list []byte) (out []echConfig, err error) {
	s := cryptobyte.String(list)
	var all cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&all) {
		return nil, errors.New("bad list")
	}
	for !all.Empty() {
		start := all
		var ver uint16
		var body, pub, su, pn, ex cryptobyte.String
		var c echConfig
		if !all.ReadUint16(&ver) || !all.ReadUint16LengthPrefixed(&body) {
			return nil, errors.New("bad config")
		}
		c.raw = start[:len(start)-len(all)]
		if ver != extECH {
			continue
		}
		if !body.ReadUint8(&c.id) || !body.ReadUint16(&c.kem) || !body.ReadUint16LengthPrefixed(&pub) || !body.ReadUint16LengthPrefixed(&su) ||
			!body.ReadUint8(&c.maxName) || !body.ReadUint8LengthPrefixed(&pn) || !body.ReadUint16LengthPrefixed(&ex) {
			return nil, errors.New("bad contents")
		}
		c.pub, c.publicName = pub, string(pn)
		for !su.Empty() {
			var a, b uint16
			if !su.ReadUint16(&a) || !su.ReadUint16(&b) {
				return nil, errors.New("bad suites")
			}
			c.suites = append(c.suites, [2]uint16{a, b})
		}
		out = append(out, c)
	}
	return out, nil
}

func newKey(id byte, publicName string) (cfg []byte, key *ecdh.PrivateKey) {
	key, _ = ecdh.X25519().GenerateKey(rand.Reader)
	var b cryptobyte.Builder
	b.AddUint16(extECH)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(0x20)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(1)
			b.AddUint16(1) // HKDF-SHA256, AES-128-GCM
			b.AddUint16(1)
			b.AddUint16(3)
		})
		b.AddUint8(64)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0)
	})
	return b.BytesOrPanic(), key
}

func listOf(cfgs ...[]byte) []byte {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range cfgs {
			b.AddBytes(c)
		}
	})
	return b.BytesOrPanic()
}

type ext struct {
	typ  uint16
	data []byte
}

// hello is a ClientHello taken apart. body has no handshake header.
type hello struct {
	head []byte // version and random
	sid  []byte
	mid  []byte // cipher suites and compression, with lengths
	exts []ext
}

func parseHello(body []byte) (*hello, []byte, error) {
	s := cryptobyte.String(body)
	var h hello
	var sid, cs, cm, ex cryptobyte.String
	if !s.ReadBytes(&h.head, 34) || !s.ReadUint8LengthPrefixed(&sid) {
		return nil, nil, errors.New("short")
	}
	at := s
	if !s.ReadUint16LengthPrefixed(&cs) || !s.ReadUint8LengthPrefixed(&cm) {
		return nil, nil, errors.New("short")
	}
	h.sid, h.mid = sid, at[:len(at)-len(s)]
	if !s.ReadUint16LengthPrefixed(&ex) {
		return nil, nil, errors.New("no extensions")
	}
	for !ex.Empty() {
		var e ext
		var d cryptobyte.String
		if !ex.ReadUint16(&e.typ) || !ex.ReadUint16LengthPrefixed(&d) {
			return nil, nil, errors.New("bad extension")
		}
		e.data = d
		h.exts = append(h.exts, e)
	}
	return &h, s, nil
}

func (h *hello) body(sid []byte) []byte {
	var b cryptobyte.Builder
	b.AddBytes(h.head)
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sid) })
	b.AddBytes(h.mid)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, e := range h.exts {
			b.AddUint16(e.typ)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.data) })
		}
	})
	return b.BytesOrPanic()
}

func (h *hello) ext(t uint16) []byte {
	for _, e := range h.exts {
		if e.typ == t {
			return e.data
		}
	}
	return nil
}

func (h *hello) name() string {
	s := cryptobyte.String(h.ext(extSNI))
	var l, n cryptobyte.String
	var t uint8
	if s.ReadUint16LengthPrefixed(&l) && l.ReadUint8(&t) && l.ReadUint16LengthPrefixed(&n) {
		return string(n)
	}
	return ""
}

// outerECH is the extension as the client sends it outside.
type outerECH struct {
	kdf, aead    uint16
	id           byte
	enc, payload []byte
}

func (h *hello) outerECH() *outerECH {
	s := cryptobyte.String(h.ext(extECH))
	var t uint8
	var o outerECH
	var enc, pl cryptobyte.String
	if !s.ReadUint8(&t) || t != 0 || !s.ReadUint16(&o.kdf) || !s.ReadUint16(&o.aead) || !s.ReadUint8(&o.id) ||
		!s.ReadUint16LengthPrefixed(&enc) || !s.ReadUint16LengthPrefixed(&pl) {
		return nil
	}
	o.enc, o.payload = enc, pl
	return &o
}

// opener opens the hellos of one connection (two after a HelloRetryRequest).
type opener struct{ r *hpke.Recipient }

func (o *opener) open(cfg []byte, key *ecdh.PrivateKey, body []byte) (*hello, error) {
	h, _, err := parseHello(body)
	if err != nil {
		return nil, err
	}
	e := h.outerECH()
	if e == nil {
		return nil, errors.New("no ECH")
	}
	if o.r == nil {
		kdf, err := hpke.NewKDF(e.kdf)
		if err != nil {
			return nil, err
		}
		aead, err := hpke.NewAEAD(e.aead)
		if err != nil {
			return nil, err
		}
		k, err := hpke.NewDHKEMPrivateKey(key)
		if err != nil {
			return nil, err
		}
		if o.r, err = hpke.NewRecipient(e.enc, k, kdf, aead, append([]byte("tls ech\x00"), cfg...)); err != nil {
			return nil, err
		}
	}
	at := bytes.Index(body, e.payload)
	aad := bytes.Clone(body)
	clear(aad[at : at+len(e.payload)])
	pt, err := o.r.Open(aad, e.payload)
	if err != nil {
		return nil, err
	}
	in, _, err := parseHello(pt)
	if err != nil {
		return nil, err
	}
	// ech_outer_extensions stands for those that are the same outside.
	var full []ext
	for _, x := range in.exts {
		if x.typ != extOuter {
			full = append(full, x)
			continue
		}
		s := cryptobyte.String(x.data)
		var l cryptobyte.String
		s.ReadUint8LengthPrefixed(&l)
		i := 0
		for !l.Empty() {
			var t uint16
			l.ReadUint16(&t)
			for i < len(h.exts) && h.exts[i].typ != t {
				i++
			}
			if i == len(h.exts) || t == extECH {
				return nil, errors.New("bad ech_outer_extensions")
			}
			full = append(full, h.exts[i])
			i++
		}
	}
	in.exts, in.sid = full, h.sid
	return in, nil
}

// sealer makes the hellos for the site.
type sealer struct {
	c   echConfig
	enc []byte
	s   *hpke.Sender
}

func newSealer(c echConfig) (*sealer, error) {
	kem, err := hpke.NewKEM(c.kem)
	if err != nil {
		return nil, err
	}
	pub, err := kem.NewPublicKey(c.pub)
	if err != nil {
		return nil, err
	}
	for _, su := range c.suites {
		kdf, err1 := hpke.NewKDF(su[0])
		aead, err2 := hpke.NewAEAD(su[1])
		if err1 != nil || err2 != nil || su[1] == 0xffff {
			continue
		}
		enc, s, err := hpke.NewSender(pub, kdf, aead, append([]byte("tls ech\x00"), c.raw...))
		if err != nil {
			return nil, err
		}
		c.suites = [][2]uint16{su}
		return &sealer{c, enc, s}, nil
	}
	return nil, errors.New("no common suite")
}

func sniData(name string) []byte {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(name)) })
	})
	return b.BytesOrPanic()
}

// seal puts inner into outer, the client's own outer hello, in place of what
// it carried. Nothing of the inner one but its key shares' groups shows.
func (s *sealer) seal(outer, inner *hello, second bool) ([]byte, error) {
	// EncodedClientHelloInner: no session id, padded.
	pt := inner.body(nil)
	pad := 0
	if n := len(inner.name()); n < int(s.c.maxName) {
		pad = int(s.c.maxName) - n
	}
	pt = append(pt, make([]byte, pad)...)
	pt = append(pt, make([]byte, 31-(len(pt)-1)%32)...)
	mk := func(payload []byte) []byte {
		var b cryptobyte.Builder
		b.AddUint8(0)
		b.AddUint16(s.c.suites[0][0])
		b.AddUint16(s.c.suites[0][1])
		b.AddUint8(s.c.id)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if !second {
				b.AddBytes(s.enc)
			}
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
		return b.BytesOrPanic()
	}
	out := *outer
	build := func(payload []byte) []byte {
		out.exts = nil
		for _, e := range outer.exts {
			switch e.typ {
			case extECH:
				e.data = mk(payload)
			case extSNI:
				e.data = sniData(s.c.publicName)
			}
			out.exts = append(out.exts, e)
		}
		return out.body(outer.sid)
	}
	aad := build(make([]byte, len(pt)+16))
	ct, err := s.s.Seal(aad, pt)
	if err != nil {
		return nil, err
	}
	return build(ct), nil
}

func msg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// record puts a message into records. minor: 1 for the first hello, 3 after.
func record(m []byte, minor byte) []byte {
	var out []byte
	for len(m) > 0 {
		n := min(len(m), 16384)
		out = append(out, 22, 3, minor, byte(n>>8), byte(n))
		out = append(out, m[:n]...)
		m = m[n:]
	}
	return out
}

var hrrRandom = []byte{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

// accepted reports whether a ServerHello (whole message) says that the site
// used the inner hello: Snake can tell, as it knows the inner random.
func accepted(sh, inner1, hrr, inner2 []byte) (bool, error) {
	if len(sh) < 40 {
		return false, errors.New("short ServerHello")
	}
	s := cryptobyte.String(sh[4:])
	var rnd []byte
	var sid cryptobyte.String
	var suite uint16
	s.Skip(2)
	s.ReadBytes(&rnd, 32)
	s.ReadUint8LengthPrefixed(&sid)
	s.ReadUint16(&suite)
	hf, ch := func() hash.Hash { return sha256.New() }, crypto.SHA256
	if suite == 0x1302 {
		hf, ch = func() hash.Hash { return sha512.New384() }, crypto.SHA384
	}
	t := hf()
	last := inner1
	if hrr != nil {
		a := hf()
		a.Write(inner1)
		t.Write(msg(254, a.Sum(nil)))
		t.Write(hrr)
		last = inner2
	}
	t.Write(last)
	conf := bytes.Clone(sh)
	clear(conf[4+2+24 : 4+2+32])
	t.Write(conf)
	prk, err := hkdf.Extract(hf, inner1[6:38], nil)
	if err != nil {
		return false, err
	}
	label := "tls13 ech accept confirmation"
	sum := t.Sum(nil)
	info := binary.BigEndian.AppendUint16(nil, 8)
	info = append(append(info, byte(len(label))), label...)
	info = append(append(info, byte(ch.Size())), sum...)
	want, err := hkdf.Expand(hf, prk, string(info), 8)
	if err != nil {
		return false, err
	}
	if len(rnd) != 32 {
		return false, fmt.Errorf("bad random")
	}
	return bytes.Equal(want, rnd[24:]), nil
}
