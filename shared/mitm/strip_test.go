package mitm

import (
	"bytes"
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

func TestStripECH(t *testing.T) {
	alpn := dnsmessage.SVCParam{Key: dnsmessage.SVCParamALPN, Value: []byte("\x02h2")}
	ech := dnsmessage.SVCParam{Key: dnsmessage.SVCParamECH, Value: []byte("keys")}
	must := func(k ...byte) dnsmessage.SVCParam {
		return dnsmessage.SVCParam{Key: dnsmessage.SVCParamMandatory, Value: k}
	}
	sig := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.UnknownResource{Type: typeRRSIG, Data: []byte{0, 65, 1, 2}}}
	other := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{TTL: 300}, Body: &dnsmessage.UnknownResource{Type: typeRRSIG, Data: []byte{0, 5, 1, 2}}}

	out, cfg, ttl, ok := StripECH(httpsAnswer(t, dnsmessage.TypeHTTPS, svc(3000, must(0, 1, 0, 5), alpn, ech), svc(20, must(0, 5), ech), sig, other))
	if !ok || string(cfg) != "keys" || ttl.Seconds() != 3000 {
		t.Fatalf("%v %q %v", ok, cfg, ttl)
	}
	if bytes.Contains(out, []byte("keys")) {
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
	} {
		if out, _, _, ok := StripECH(msg); ok || out != nil {
			t.Errorf("%s: changed", name)
		}
	}
}
