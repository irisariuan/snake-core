package dnslookup

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// serve answers one query per datagram with handler's message.
func serve(t *testing.T, handler func(q dnsmessage.Message) dnsmessage.Message) (string, func() int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	var tcp atomic.Int32
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			_ = q.Unpack(b[:n])
			r := handler(q)
			out, _ := r.Pack()
			_, _ = pc.WriteTo(out, a)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tcp.Add(1)
			var l [2]byte
			_, _ = c.Read(l[:])
			b := make([]byte, int(l[0])<<8|int(l[1]))
			_, _ = c.Read(b)
			var q dnsmessage.Message
			_ = q.Unpack(b)
			r := handler(q)
			r.Truncated = false
			out, _ := r.Pack()
			_, _ = c.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
			c.Close()
		}
	}()
	return pc.LocalAddr().String(), func() int { return int(tcp.Load()) }
}

func to(server string) Asker {
	return Over(func(ctx context.Context, network string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server)
	})
}

func lookup(server, name, typ string, wait time.Duration) Result {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return Lookup(ctx, to(server), name, typ)
}

func TestLookup(t *testing.T) {
	cn := dnsmessage.MustNewName("edge.example.net.")
	srv, _ := serve(t, func(q dnsmessage.Message) dnsmessage.Message {
		h := dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
		switch q.Questions[0].Type {
		case dnsmessage.TypeA:
			h.Type = dnsmessage.TypeCNAME
			h2 := dnsmessage.ResourceHeader{Name: cn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.CNAMEResource{CNAME: cn}}, {Header: h2, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
		case dnsmessage.TypeMX:
			h.Type = dnsmessage.TypeMX
			m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.MXResource{Pref: 10, MX: cn}}}
		default:
			m.RCode = dnsmessage.RCodeNameError
		}
		return m
	})
	r := lookup(srv, "WWW.Example.com.", "a", 2*time.Second)
	if r.Error != "" || r.Rcode != "NOERROR" || len(r.Records) != 2 {
		t.Fatalf("%+v", r)
	}
	if r.Records[0].Type != "CNAME" || r.Records[0].Data != "edge.example.net" || r.Records[1].Data != "192.0.2.7" || r.Records[1].TTL != 30 || r.Name != "www.example.com" {
		t.Fatalf("records %+v", r.Records)
	}
	if r := lookup(srv, "example.com", "MX", 2*time.Second); len(r.Records) != 1 || r.Records[0].Data != "10 edge.example.net" {
		t.Fatalf("MX %+v", r)
	}
	if r := lookup(srv, "192.0.2.7", "A", 2*time.Second); r.Rcode != "NXDOMAIN" || r.Type != "PTR" || r.Name != "7.2.0.192.in-addr.arpa" {
		t.Fatalf("PTR %+v", r)
	}
	if r := lookup(srv, "example.com", "BOGUS", time.Second); !strings.Contains(r.Error, "not a kind of record") {
		t.Fatalf("bad type: %+v", r)
	}
}

func TestLookupTruncatedRetriesTCP(t *testing.T) {
	srv, tcp := serve(t, func(q dnsmessage.Message) dnsmessage.Message {
		h := dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 5}
		return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, Questions: q.Questions,
			Answers: []dnsmessage.Resource{{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}}}}}
	})
	r := lookup(srv, "example.com", "TXT", 2*time.Second)
	if r.Error != "" || !r.TCP || tcp() != 1 || len(r.Records) != 1 || r.Records[0].Data != `"v=spf1 -all"` {
		t.Fatalf("%+v tcp=%d", r, tcp())
	}
}

func TestServerAndReverse(t *testing.T) {
	for in, want := range map[string]string{"9.9.9.9": "9.9.9.9:53", "1.1.1.1:5353": "1.1.1.1:5353", "2606:4700::1111": "[2606:4700::1111]:53",
		"[2606:4700::1111]:853": "[2606:4700::1111]:853", "[2606:4700::1111]": "[2606:4700::1111]:53", " ::ffff:9.9.9.9 ": "9.9.9.9:53"} {
		if got, err := Server(in); err != nil || got.String() != want {
			t.Errorf("Server(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "1.1.1.1:0", "a b", "dns.example"} {
		if _, err := Server(bad); err == nil {
			t.Errorf("Server(%q) accepted", bad)
		}
	}
	if n, ty := QueryName("2001:db8::1", "A"); ty != "PTR" || !strings.HasPrefix(n, "1.0.0.0.") || !strings.HasSuffix(n, ".8.b.d.0.1.0.0.2.ip6.arpa") {
		t.Fatalf("%s %s", n, ty)
	}
}

// A lost question is asked again; an answer to another question is not
// taken for ours.
func TestLookupLostAndStray(t *testing.T) {
	old := resend
	resend = 50 * time.Millisecond
	defer func() { resend = old }()
	n := 0
	srv, _ := serve(t, func(q dnsmessage.Message) dnsmessage.Message {
		n++
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
		switch n {
		case 1:
			m.ID++
		case 2:
			m.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("other.example."), Type: q.Questions[0].Type, Class: dnsmessage.ClassINET}}
		}
		return m
	})
	if r := lookup(srv, "example.com", "A", 5*time.Second); r.Error != "" || r.Rcode != "NOERROR" {
		t.Fatalf("%+v", r)
	}
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	if r := lookup(silent.LocalAddr().String(), "example.com", "A", 200*time.Millisecond); r.Error != "no answer in time" {
		t.Fatalf("%+v", r)
	}
}

func TestBadNames(t *testing.T) {
	ask := func(context.Context, string, []byte) ([]byte, error) { t.Error("asked"); return nil, nil }
	for _, n := range []string{"", ".", "a b", "a\nb", "bücher.example", "a..b", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130)} {
		if r := Lookup(context.Background(), ask, n, "A"); r.Error == "" {
			t.Errorf("%q: %+v", n, r)
		}
	}
}

func TestData(t *testing.T) {
	h := &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}}
	h.SetParam(dnsmessage.SVCParamALPN, []byte("\x02h3\x02h2"))
	h.SetParam(dnsmessage.SVCParamPort, []byte{1, 187})
	h.SetParam(dnsmessage.SVCParamIPv4Hint, []byte{192, 0, 2, 1, 192, 0, 2, 2})
	h.SetParam(dnsmessage.SVCParamECH, []byte{1, 2, 3})
	for want, b := range map[string]dnsmessage.ResourceBody{
		`1 . alpn="h3,h2" port=443 ipv4hint=192.0.2.1,192.0.2.2 ech=AQID`: h,
		`0 issue "letsencrypt.org"`:                                       &dnsmessage.UnknownResource{Type: Types["CAA"], Data: []byte("\x00\x05issueletsencrypt.org")},
		`\# 2 0009`:                                                       &dnsmessage.UnknownResource{Type: Types["CAA"], Data: []byte{0, 9}},
	} {
		if got := data(b); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	h.SetParam(dnsmessage.SVCParamALPN, []byte{9, 'h'}) // cut short
	data(h)
}
