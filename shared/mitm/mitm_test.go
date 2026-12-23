package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var say = &Wording{Name: "Test <CA>", Organization: "Test", ProfileID: "test.ca.", Certificate: "A & B", Profile: "C",
	NoClock: errors.New("no clock"), TooEarly: errors.New("too early"), Expired: errors.New("expired")}

func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, _, _, err := Generate(say, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

func TestAuthority(t *testing.T) {
	ca, cert, key, err := Generate(say, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	both := append(append([]byte(nil), cert...), key...)
	for _, b := range [][2][]byte{{cert, key}, {both, both}} {
		if again, err := Parse(say, b[0], b[1]); err != nil || !again.Cert.Equal(ca.Cert) {
			t.Fatal(err)
		}
	}
	if _, err := Parse(say, cert, cert); err != ErrDamaged {
		t.Error(err)
	}
	if _, other, _, _ := Generate(say, time.Now()); true {
		if _, err := Parse(say, other, key); err != ErrMismatch {
			t.Error(err)
		}
	}
	for _, name := range []string{"www.example.com", strings.Repeat("a", 60) + ".www.example.com", "192.168.50.1", "fd00::1"} {
		l, err := ca.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Leaf.Verify(x509.VerifyOptions{Roots: pool(ca.Cert), DNSName: name}); err != nil {
			t.Error(err)
		}
		if l2, _ := ca.Leaf(name); l2 != l {
			t.Error("made again")
		}
	}
	p := string(ca.MobileConfig())
	if !strings.Contains(p, "com.apple.security.root") || !strings.Contains(p, "Test &lt;CA&gt; ") || !strings.Contains(p, "A &amp; B") || strings.Contains(p, "PRIVATE") {
		t.Error(p)
	}
	for at, want := range map[time.Time]error{
		time.Now(): nil, time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC): say.NoClock,
		time.Now().Add(-72 * time.Hour): say.TooEarly, time.Now().Add(caLifetime): say.Expired,
	} {
		ca.Now = func() time.Time { return at }
		if got := ca.Usable(); got != want {
			t.Errorf("%s: %v, want %v", at, got, want)
		}
	}
	if _, _, _, err := Generate(say, time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC)); err != say.NoClock {
		t.Error(err)
	}
}

// dnsAnswer builds an answer with HTTPS records for name.
func dnsAnswer(t *testing.T, q []byte, recs ...dnsmessage.HTTPSResource) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(qs)
	_ = b.StartAnswers()
	for _, r := range recs {
		if err := b.HTTPSResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 300}, r); err != nil {
			t.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLookupECH(t *testing.T) {
	want := []byte{0, 4, 1, 2, 3, 4}
	var asked []string
	ask := func(ctx context.Context, network string, q []byte) []byte {
		var p dnsmessage.Parser
		p.Start(q)
		qu, _ := p.Question()
		asked = append(asked, network+" "+qu.Name.String()+" "+qu.Type.String())
		var recs []dnsmessage.HTTPSResource
		switch qu.Name.String() {
		case "alias.example.":
			recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 0, Target: dnsmessage.MustNewName("cdn.example.")}})
		case "cdn.example.":
			other := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
			other.SetParam(dnsmessage.SVCParamPort, []byte{0x20, 0xfb}) // port 8443: not ours
			other.SetParam(dnsmessage.SVCParamECH, []byte{9, 9})
			r := dnsmessage.SVCBResource{Priority: 2, Target: dnsmessage.MustNewName(".")}
			r.SetParam(dnsmessage.SVCParamALPN, []byte{2, 'h', '2'})
			r.SetParam(dnsmessage.SVCParamECH, want)
			recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: other}, dnsmessage.HTTPSResource{SVCBResource: r})
		case "plain.example.":
			r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
			r.SetParam(dnsmessage.SVCParamALPN, []byte{2, 'h', '2'})
			recs = append(recs, dnsmessage.HTTPSResource{SVCBResource: r})
		}
		return dnsAnswer(t, q, recs...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg, ttl, err := LookupECH(ctx, ask, "alias.example")
	if err != nil || !bytes.Equal(cfg, want) || ttl != 5*time.Minute {
		t.Fatalf("alias: %v %v %v", cfg, ttl, err)
	}
	if len(asked) != 2 || asked[0] != "udp alias.example. TypeHTTPS" || asked[1] != "udp cdn.example. TypeHTTPS" {
		t.Fatalf("asked %v", asked)
	}
	for _, name := range []string{"plain.example", "none.example"} {
		if cfg, _, err := LookupECH(ctx, ask, name); err != nil || cfg != nil {
			t.Fatalf("%s: %v %v", name, cfg, err)
		}
	}
}

func TestECHCache(t *testing.T) {
	var c ECHCache
	now := time.Now()
	c.Put("a.test", []byte{1}, time.Minute, now)
	c.Put("b.test", nil, time.Minute, now)
	if cfg, ok := c.Get("a.test", now); !ok || cfg == nil {
		t.Error("lost")
	}
	if cfg, ok := c.Get("b.test", now); !ok || cfg != nil {
		t.Error("a site known to have none")
	}
	if _, ok := c.Get("a.test", now.Add(time.Minute)); ok {
		t.Error("too old")
	}
}

type blockPath string

func (b blockPath) Request(req *http.Request, host string) bool { return req.URL.Path == string(b) }
func (blockPath) Response(*http.Response, string) bool          { return false }
func (blockPath) Finish(error)                                  {}

// throughRelay is a client whose connections go through relay to the site.
func throughRelay(t *testing.T, proto string, site http.HandlerFunc, relay func(app, site *tls.Conn)) *http.Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(site)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := newTestCA(t)
	leaf, err := ca.Leaf("site.test")
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: pool(ca.Cert), ServerName: "site.test"},
		ForceAttemptHTTP2:  proto == "h2",
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			go func() {
				defer ln.Close()
				c, err := ln.Accept()
				if err != nil {
					return
				}
				relay(tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{proto}}),
					tls.Client(Watch(raw), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}}))
			}()
			return net.Dial("tcp", ln.Addr().String())
		},
	}
	if proto != "h2" {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestRelays(t *testing.T) {
	site := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cut" {
			c := w.(http.Hijacker)
			raw, _, _ := c.Hijack()
			io.WriteString(raw, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhalf of it")
			raw.(*tls.Conn).NetConn().Close() // no goodbye
			return
		}
		io.WriteString(w, r.Proto+" "+r.URL.RawQuery+" "+r.Header.Get("X-Forwarded-For"))
	}
	for _, proto := range []string{"h2", "http/1.1"} {
		for _, asHTTP := range []bool{true, false} {
			talks := 0
			c := throughRelay(t, proto, site, func(app, up *tls.Conn) {
				if app.Handshake() != nil || up.Handshake() != nil {
					return
				}
				if asHTTP {
					(&HTTP{App: app, Site: up, Proto: proto, Host: "site.test", Blocked: "no", Talks: func() { talks++ },
						Exchange: func() Exchange { return blockPath("/blocked") }}).Relay()
				} else {
					Relay(app, up, func() { talks++ })
				}
			})
			get := func(path string) (int, string, error) {
				req, _ := http.NewRequest("GET", "https://site.test"+path, nil)
				req.Header.Set("X-Forwarded-For", "mine")
				res, err := c.Do(req)
				if err != nil {
					return 0, "", err
				}
				defer res.Body.Close()
				b, err := io.ReadAll(res.Body)
				return res.StatusCode, string(b), err
			}
			if code, b, err := get("/x?a;b"); err != nil || code != 200 || !strings.HasSuffix(b, " a;b mine") {
				t.Fatalf("%s, as HTTP %v: %d %q %v", proto, asHTTP, code, b, err)
			}
			if asHTTP {
				if code, b, err := get("/blocked"); err != nil || code != 403 || b != "no" {
					t.Errorf("%s: %d %q %v", proto, code, b, err)
				}
			}
			// (Passed on as bytes, Go's client would not notice either.)
			if proto == "http/1.1" && asHTTP {
				if _, b, err := get("/cut"); err == nil {
					t.Errorf("the cut answer %q passed for a whole one", b)
				}
			}
		}
	}
}
