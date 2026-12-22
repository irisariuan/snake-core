package sni

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// realHello captures the ClientHello crypto/tls sends for serverName.
func realHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	var buf []byte
	tmp := make([]byte, 4096)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := b.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if _, perr := parseHello(buf); perr != errNeedMore || err != nil {
			break
		}
	}
	a.Close()
	b.Close()
	return buf
}

// buildHello builds a single-record ClientHello with the given extensions.
func buildHello(exts ...[]byte) []byte {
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

func sniExt(name string) []byte {
	n := len(name)
	list := append([]byte{0, byte(n >> 8), byte(n)}, name...)
	data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return append([]byte{0, 0, byte(len(data) >> 8), byte(len(data))}, data...)
}

func TestConnections(t *testing.T) {
	hello := buildHello(sniExt("www.example.com"))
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
	b := realHello(t, "WWW.Netflix.com")
	h, err := parseHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.ServerName != "www.netflix.com" || h.ECH {
		t.Fatalf("got %+v", h)
	}
	// Every strict prefix asks for more data.
	for i := 0; i < len(b); i += 7 {
		if _, err := parseHello(b[:i]); err != errNeedMore {
			t.Fatalf("prefix %d: %v", i, err)
		}
	}
}

func TestParseFragmentedHello(t *testing.T) {
	one := buildHello(sniExt("api.example.com"))
	hs := one[5:]
	// Split the handshake message over three records.
	var b []byte
	for _, part := range [][]byte{hs[:3], hs[3:20], hs[20:]} {
		b = append(b, 0x16, 3, 1, byte(len(part)>>8), byte(len(part)))
		b = append(b, part...)
	}
	h, err := parseHello(b)
	if err != nil || h.ServerName != "api.example.com" {
		t.Fatalf("got %+v %v", h, err)
	}
}

func TestParseHelloVariants(t *testing.T) {
	ech := []byte{0xfe, 0x0d, 0, 1, 0}
	h, err := parseHello(buildHello(sniExt("cloudflare-ech.com"), ech))
	if err != nil || !h.ECH || h.ServerName != "cloudflare-ech.com" {
		t.Fatalf("ech: %+v %v", h, err)
	}
	h, err = parseHello(buildHello())
	if err != nil || h.ServerName != "" {
		t.Fatalf("no sni: %+v %v", h, err)
	}
	if h, _ := parseHello(buildHello(sniExt("bad name\n.com"))); h.ServerName != "" {
		t.Fatalf("invalid name accepted: %q", h.ServerName)
	}
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\n"), {0x16, 3, 1, 0, 4, 2, 0, 0, 0}, {0x17, 3, 3, 0, 1, 0}} {
		if _, err := parseHello(b); err != errNotTLS {
			t.Errorf("%q: %v, want not TLS", b, err)
		}
	}
	// Truncated extensions are rejected, not read out of bounds.
	b := buildHello(sniExt("example.com"))
	b[len(b)-len(sniExt("example.com"))+2] = 0xff // extension length past the end
	if _, err := parseHello(b); err != errNotTLS {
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
		pkts, err := parseDatagram(d)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		var s cryptoStream
		for _, p := range pkts {
			if err := s.add(p.frags); err != nil {
				t.Fatal(err)
			}
		}
		h, err := s.hello()
		if want := strings.Fields(k)[1]; err != nil || h.ServerName != want || h.ECH {
			t.Errorf("%s: %+v %v", k, h, err)
		}
		got++
		// Any change to the protected packet is detected. (aioquic pads
		// the datagram after the packet, so change a byte inside it.)
		bad := append([]byte(nil), d...)
		bad[300] ^= 1
		if _, err := parseDatagram(bad); err == nil {
			t.Errorf("%s: corrupted packet accepted", k)
		}
	}
	if got != 2 {
		t.Fatalf("%d fixtures", got)
	}
}

// quicHello returns the ClientHello crypto/tls sends over QUIC (handshake
// message, no record header). With its post-quantum key share it is too
// big for one packet, like a browser's.
func quicHello(t *testing.T, name string) []byte {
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

// helloMsg strips the record header from buildHello's output.
func helloMsg(rec []byte) []byte { return rec[5:] }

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

func cryptoFrame(off int, data []byte) []byte {
	f := appendVarint([]byte{0x06}, uint64(off))
	f = appendVarint(f, uint64(len(data)))
	return append(f, data...)
}

// sealInitial builds a protected client Initial packet carrying frames,
// padded to the 1200 bytes clients must send.
func sealInitial(t *testing.T, v *quicVersion, ver uint32, dcid []byte, pn uint32, frames []byte) []byte {
	t.Helper()
	keys, err := clientInitialKeys(v, dcid)
	if err != nil {
		t.Fatal(err)
	}
	hdrLen := 1 + 4 + 1 + len(dcid) + 1 + 0 + 1 + 2 + 2 // no SCID, empty token, 2-byte length, 2-byte pn
	if pad := 1200 - hdrLen - len(frames) - 16; pad > 0 {
		frames = append(frames, make([]byte, pad)...) // PADDING frames
	}
	hdr := []byte{0xc0 | v.initialType<<4 | 1}
	hdr = binary.BigEndian.AppendUint32(hdr, ver)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID length
	hdr = append(hdr, 0) // token length
	l := 2 + len(frames) + 16
	hdr = append(hdr, byte(l>>8)|0x40, byte(l))
	pnOff := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))
	nonce := append([]byte(nil), keys.iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(uint64(pn) >> (8 * i))
	}
	pkt := keys.aead.Seal(append([]byte(nil), hdr...), nonce, frames, hdr)
	var mask [16]byte
	keys.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

// splitInitials spreads a ClientHello over packets the way browsers do:
// CRYPTO frames cut at random points, shuffled within each packet, mixed
// with PING frames.
func splitInitials(t *testing.T, v *quicVersion, ver uint32, dcid, hello []byte, per int, rnd *rand.Rand) [][]byte {
	t.Helper()
	var out [][]byte
	pn := uint32(0)
	for start := 0; start < len(hello); start += per {
		end := min(start+per, len(hello))
		var frames [][]byte
		for off := start; off < end; {
			n := min(1+rnd.Intn(300), end-off)
			frames = append(frames, cryptoFrame(off, hello[off:off+n]))
			off += n
		}
		rnd.Shuffle(len(frames), func(a, b int) { frames[a], frames[b] = frames[b], frames[a] })
		payload := []byte{0x01} // PING
		for _, f := range frames {
			payload = append(payload, f...)
		}
		out = append(out, sealInitial(t, v, ver, dcid, pn, payload))
		pn++
	}
	return out
}

func TestQUICSplitHello(t *testing.T) {
	hello := quicHello(t, "Play.Example.TV")
	if len(hello) < 1200 {
		t.Logf("ClientHello is %d bytes (no post-quantum key share?)", len(hello))
	}
	rnd := rand.New(rand.NewSource(1))
	for _, c := range []struct {
		v   *quicVersion
		ver uint32
	}{{quicV1, 1}, {quicV2, 0x6b3343cf}, {quicDraft29, 0xff00001d}} {
		dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		pkts := splitInitials(t, c.v, c.ver, dcid, hello, 700, rnd)
		if len(pkts) < 2 {
			t.Fatalf("%d packets", len(pkts))
		}
		// Delivered in reverse order: the stream is complete only with all.
		var s cryptoStream
		for i := len(pkts) - 1; i >= 0; i-- {
			ps, err := parseDatagram(pkts[i])
			if err != nil {
				t.Fatalf("%x packet %d: %v", c.ver, i, err)
			}
			for _, p := range ps {
				_ = s.add(p.frags)
			}
			h, err := s.hello()
			if i > 0 && err != errNeedMore {
				t.Fatalf("%x: complete after packet %d: %+v %v", c.ver, i, h, err)
			}
			if i == 0 && (err != nil || h.ServerName != "play.example.tv") {
				t.Fatalf("%x: %+v %v", c.ver, h, err)
			}
		}
	}
}

func TestQUICPartialHello(t *testing.T) {
	// SNI first, then a big extension that is cut off.
	big := append([]byte{0x00, 0x15, 0x05, 0x00}, make([]byte, 0x500)...)
	msg := helloMsg(buildHello(sniExt("a.example.com"), big))
	var s cryptoStream
	_ = s.add([]cryptoFrag{{0, msg[:200]}})
	if _, err := s.hello(); err != errNeedMore {
		t.Fatal(err)
	}
	if h := s.partialHello(); h.ServerName != "a.example.com" {
		t.Fatalf("%+v", h)
	}
	// Server name extension itself cut off: nothing.
	var s2 cryptoStream
	_ = s2.add([]cryptoFrag{{0, msg[:50]}})
	if h := s2.partialHello(); h.ServerName != "" {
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
		if _, err := parseDatagram(b); err == nil {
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
	var s cryptoStream
	if err := s.add([]cryptoFrag{{maxHello, []byte{1}}}); err == nil {
		t.Error("offset past maxHello accepted")
	}
}
