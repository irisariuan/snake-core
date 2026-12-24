package mitm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func httpsAnswer(t *testing.T, q dnsmessage.Type, rs ...dnsmessage.Resource) []byte {
	t.Helper()
	n := dnsmessage.MustNewName("a.example.")
	for i := range rs {
		rs[i].Header.Name, rs[i].Header.Class = n, dnsmessage.ClassINET
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, Response: true, AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: n, Type: q, Class: dnsmessage.ClassINET}}, Answers: rs}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func svc(ttl uint32, params ...dnsmessage.SVCParam) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: ttl},
		Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("."), Params: params}}}
}

// config is an ECHConfigList for a KEM.
func config(t *testing.T, kem uint16) []byte {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := binary.BigEndian.AppendUint16([]byte{1}, kem)
	c = append(append(c, 0, 32), k.PublicKey().Bytes()...)
	c = append(c, 0, 4, 0, 1, 0, 1, 32, 9)
	c = append(append(c, "a.example"...), 0, 0)
	c = append([]byte{0xfe, 0x0d, 0, byte(len(c))}, c...)
	return append([]byte{0, byte(len(c))}, c...)
}

func TestStripECH(t *testing.T) {
	alpn := dnsmessage.SVCParam{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2")}
	keys := config(t, 0x20)
	ech := dnsmessage.SVCParam{Key: dnsmessage.SVCParamECH, Value: keys}
	hint := dnsmessage.SVCParam{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{1, 2, 3, 4}}
	port := dnsmessage.SVCParam{Key: dnsmessage.SVCParamPort, Value: []byte{0x20, 0xfb}}
	must := func(k ...byte) dnsmessage.SVCParam {
		return dnsmessage.SVCParam{Key: dnsmessage.SVCParamMandatory, Value: k}
	}
	sig := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.UnknownResource{Type: typeRRSIG, Data: []byte{0, 65, 1, 2}}}
	other := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.UnknownResource{Type: typeRRSIG, Data: []byte{0, 5, 1, 2}}}

	out, cfg, ttl, ok := StripECH(httpsAnswer(t, dnsmessage.TypeHTTPS, svc(3000, must(0, 1, 0, 4, 0, 5), alpn, hint, ech), svc(20, must(0, 5), ech), sig, other))
	if !ok || !bytes.Equal(cfg, keys) || ttl.Seconds() != 3000 {
		t.Fatalf("%v %q %v", ok, cfg, ttl)
	}
	if bytes.Contains(out, keys) {
		t.Fatal("the keys are still there")
	}
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if m.ID != 7 || m.AuthenticData || len(m.Answers) != 3 {
		t.Fatalf("%+v", m)
	}
	one, two := m.Answers[0].Body.(*dnsmessage.HTTPSResource), m.Answers[1].Body.(*dnsmessage.HTTPSResource)
	if len(one.Params) != 2 || !bytes.Equal(one.Params[0].Value, []byte{0, 1}) || string(one.Params[1].Value) != "\x02h2" || len(two.Params) != 0 {
		t.Fatalf("%+v %+v", one, two)
	}
	if m.Answers[0].Header.TTL != strippedTTL || m.Answers[1].Header.TTL != 20 || m.Answers[2].Header.TTL != 300 {
		t.Fatalf("TTLs %+v", m.Answers)
	}

	a := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}}
	for name, msg := range map[string][]byte{
		"no key":     httpsAnswer(t, dnsmessage.TypeHTTPS, svc(300, alpn)),
		"an address": httpsAnswer(t, dnsmessage.TypeA, a),
		"cut short":  httpsAnswer(t, dnsmessage.TypeHTTPS, svc(300, ech))[:40],
		"nothing":    nil,
		// Not for port 443, whose connections are intercepted.
		"other port": httpsAnswer(t, dnsmessage.TypeHTTPS, svc(300, port, ech)),
		"SVCB":       httpsAnswer(t, dnsmessage.TypeSVCB, svc(300, ech)),
		"named port": bytes.Replace(httpsAnswer(t, dnsmessage.TypeHTTPS, svc(300, ech)), []byte("\x01a"), []byte("\x01_"), 1),
		// Snake could not hide the name in the program's place.
		"unknown algorithm": httpsAnswer(t, dnsmessage.TypeHTTPS, svc(300, dnsmessage.SVCParam{Key: dnsmessage.SVCParamECH, Value: config(t, 0x7777)})),
	} {
		if out, _, _, ok := StripECH(msg); ok || out != nil {
			t.Errorf("%s: changed", name)
		}
	}
}
