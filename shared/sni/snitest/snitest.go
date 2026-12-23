// Package snitest makes the ClientHellos and QUIC packets that tests of
// package sni, and of what uses it, read. It has its own key derivation, so
// that a mistake in the one of package sni shows.
package snitest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

// Version is a QUIC version that packets are made for.
type Version struct {
	Number      uint32
	salt        string
	label       string // of the keys: "quic" or "quicv2"
	initialType byte
}

// The versions (RFC 9001 section 5.2, RFC 9369 section 3.3.1).
var (
	V1      = Version{1, "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a", "quic", 0}
	V2      = Version{0x6b3343cf, "\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9", "quicv2", 1}
	Draft29 = Version{0xff00001d, "\xaf\xbf\xec\x28\x99\x93\xd2\x4c\x9e\x97\x86\xf1\x9c\x61\x11\xe0\x43\x90\xa8\x99", "quic", 0}
)

// Real is the ClientHello (one TLS record) crypto/tls sends for a name.
func Real(t testing.TB, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	_ = b.SetReadDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(b, head); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(head[3:]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(head, body...)
}

// Hello is a ClientHello in one TLS record, with these extensions.
func Hello(exts ...[]byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{3, 3})
	body.Write(make([]byte, 32))
	body.WriteByte(0)                 // session id
	body.Write([]byte{0, 2, 0x13, 1}) // one cipher suite
	body.Write([]byte{1, 0})          // compression: null
	var ext bytes.Buffer
	for _, e := range exts {
		ext.Write(e)
	}
	body.Write([]byte{byte(ext.Len() >> 8), byte(ext.Len())})
	body.Write(ext.Bytes())
	hs := append([]byte{1, 0, byte(body.Len() >> 8), byte(body.Len())}, body.Bytes()...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// Message is Hello without the header of its record, as QUIC carries it.
func Message(exts ...[]byte) []byte { return Hello(exts...)[5:] }

// Name is the server_name extension.
func Name(name string) []byte {
	n := len(name)
	list := append([]byte{0, byte(n >> 8), byte(n)}, name...)
	data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return append([]byte{0, 0, byte(len(data) >> 8), byte(len(data))}, data...)
}

// RealQUIC is the ClientHello crypto/tls sends over QUIC (handshake
// message, no record header). With its post-quantum key share it is too
// big for one packet, like a browser's.
func RealQUIC(t testing.TB, name string) []byte {
	t.Helper()
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}})
	c.SetTransportParameters([]byte{0x04, 0x04, 0x80, 0x10, 0x00, 0x00})
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for {
		ev := c.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			t.Fatal("no ClientHello")
		case tls.QUICWriteData:
			if ev.Level == tls.QUICEncryptionLevelInitial {
				return append([]byte(nil), ev.Data...)
			}
		}
	}
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	default:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	}
}

// Crypto is a CRYPTO frame.
func Crypto(off int, data []byte) []byte {
	f := appendVarint([]byte{0x06}, uint64(off))
	f = appendVarint(f, uint64(len(data)))
	return append(f, data...)
}

// expand is TLS 1.3's HKDF-Expand-Label with an empty context.
func expand(secret []byte, label string, n int) []byte {
	info := string([]byte{0, byte(n), byte(len("tls13 ") + len(label))}) + "tls13 " + label + "\x00"
	out, err := hkdf.Expand(sha256.New, secret, info, n)
	if err != nil {
		panic(err)
	}
	return out
}

func block(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return b
}

// Initial is a client Initial packet with these frames, protected as RFC
// 9001 section 5 has it and padded to the 1200 bytes clients must send.
func Initial(v Version, dcid []byte, pn uint32, frames []byte) []byte {
	initial, err := hkdf.Extract(sha256.New, dcid, []byte(v.salt))
	if err != nil {
		panic(err)
	}
	secret := expand(initial, "client in", 32)
	aead, err := cipher.NewGCM(block(expand(secret, v.label+" key", 16)))
	if err != nil {
		panic(err)
	}
	hdrLen := 1 + 4 + 1 + len(dcid) + 1 + 0 + 1 + 2 + 2 // no SCID, empty token, 2-byte length, 2-byte pn
	frames = append([]byte(nil), frames...)
	if pad := 1200 - hdrLen - len(frames) - 16; pad > 0 {
		frames = append(frames, make([]byte, pad)...) // PADDING frames
	}
	hdr := []byte{0xc0 | v.initialType<<4 | 1}
	hdr = binary.BigEndian.AppendUint32(hdr, v.Number)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID length
	hdr = append(hdr, 0) // token length
	l := 2 + len(frames) + 16
	hdr = append(hdr, byte(l>>8)|0x40, byte(l))
	pnOff := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))
	nonce := expand(secret, v.label+" iv", 12)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(uint64(pn) >> (8 * i))
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, frames, hdr)
	var mask [16]byte
	block(expand(secret, v.label+" hp", 16)).Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

// Split spreads a ClientHello over packets the way browsers do: CRYPTO
// frames cut at random points, shuffled within each packet, mixed with
// PING frames.
func Split(v Version, dcid, hello []byte, per int, rnd *rand.Rand) [][]byte {
	var out [][]byte
	for start := 0; start < len(hello); start += per {
		end := min(start+per, len(hello))
		var frames [][]byte
		for off := start; off < end; {
			n := min(1+rnd.Intn(300), end-off)
			frames = append(frames, Crypto(off, hello[off:off+n]))
			off += n
		}
		rnd.Shuffle(len(frames), func(a, b int) { frames[a], frames[b] = frames[b], frames[a] })
		payload := []byte{0x01} // PING
		for _, f := range frames {
			payload = append(payload, f...)
		}
		out = append(out, Initial(v, dcid, uint32(len(out)), payload))
	}
	return out
}
