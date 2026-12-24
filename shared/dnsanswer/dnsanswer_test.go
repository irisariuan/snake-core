package dnsanswer

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func response(t *testing.T, cnames []string, addrs ...string) []byte {
	t.Helper()
	name := dnsmessage.MustNewName("WWW.Example.com.")
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	add := func(ttl int, b dnsmessage.ResourceBody) {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: uint32(ttl)}, Body: b})
	}
	for _, c := range cnames {
		add(5, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(c)})
	}
	for i, a := range addrs {
		if ip := netip.MustParseAddr(a); ip.Is4() {
			add(300-100*i, &dnsmessage.AResource{A: ip.As4()})
		} else {
			add(300-100*i, &dnsmessage.AAAAResource{AAAA: ip.As16()})
		}
	}
	add(1, &dnsmessage.TXTResource{TXT: []string{"skipped"}})
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParse(t *testing.T) {
	msg := response(t, []string{"Edge.CDN.example.", "www.example.com.", "last.example."}, "192.0.2.1", "2001:db8::1")
	a, ok := Parse(msg, 16)
	if !ok || a.Broken || !slices.Equal(a.Names, []string{"www.example.com", "edge.cdn.example", "last.example"}) {
		t.Fatalf("%+v %v", a, ok)
	}
	if len(a.Addrs) != 2 || a.Addrs[0].String() != "192.0.2.1" || a.Addrs[1].String() != "2001:db8::1" || a.TTL != 200*time.Second {
		t.Errorf("%+v", a)
	}
	if a, _ := Parse(msg, 2); len(a.Names) != 2 || len(a.Addrs) != 2 {
		t.Errorf("too many names: %+v", a)
	}
	// Cut off at every length: never more than the whole says.
	for i := range msg {
		b, ok := Parse(msg[:i], 16)
		if ok && !b.Broken {
			t.Fatalf("%d of %d bytes: read as whole", i, len(msg))
		}
		if len(b.Names) > len(a.Names) || len(b.Addrs) > len(a.Addrs) {
			t.Fatalf("%d bytes: %+v", i, b)
		}
	}
	msg[2] &^= 0x80 // a query
	if _, ok := Parse(msg, 16); ok {
		t.Error("a query was read as a response")
	}
}

func BenchmarkManyNames(b *testing.B) {
	name := dnsmessage.MustNewName("a.example.")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	for i := range 2000 {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
			Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(fmt.Sprintf("n%d.example.", i))}})
	}
	msg, _ := m.Pack()
	for b.Loop() {
		Parse(msg, 64)
	}
}
