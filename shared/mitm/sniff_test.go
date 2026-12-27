package mitm

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSniff(t *testing.T) {
	for _, c := range []struct {
		says []string
		http bool
	}{
		{[]string{"GET /chat HTTP/1.1\r\nHost: a\r\n\r\n"}, true},
		{[]string{"G", "ET /", "chat HTTP/1.", "0\n"}, true},
		{[]string{"GET /" + strings.Repeat("x", 10_000) + " HTTP/1.1\r\n"}, true},
		{[]string{"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"}, false},
		{[]string{"GET key\r\n"}, false},
		{[]string{"NICK snake\r\n"}, false},
		{[]string{"\x00\x01GET / HTTP/1.1\r\n"}, false},
		{[]string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}, false},
		{[]string{"GET /" + strings.Repeat("x", sniffMax+1)}, false},
		{nil, false}, // it only ends
	} {
		app, proxy := tlsPair(t)
		site, far := tlsPair(t)
		go func() {
			for _, s := range c.says {
				io.WriteString(app, s)
			}
			if c.says == nil {
				app.CloseWrite()
			}
		}()
		all := strings.Join(c.says, "")
		start, talks := time.Now(), 0
		a, s, is, said := Sniff(proxy, site, func() { talks++ })
		if is != c.http || said != (c.says != nil) || said != (talks == 1) {
			t.Errorf("%.40q: %v, said %v, %d talks", all, is, said, talks)
		}
		if took := time.Since(start); took > firstLine/2 {
			t.Errorf("%.40q took %v", all, took)
		}
		// Nothing is lost, also of what comes later, and the site's side
		// does not count as cut off.
		later := ""
		if c.says != nil {
			later = "later"
			go func() {
				io.WriteString(app, later)
				app.CloseWrite()
			}()
		}
		if b, err := io.ReadAll(a); err != nil || string(b) != all+later {
			t.Errorf("%.40q: %.40q %v", all, b, err)
		}
		go func() {
			io.WriteString(far, "hello")
			far.CloseWrite()
		}()
		if s.NetConn().(*Watched).Cut() {
			t.Errorf("%.40q: the site's connection counts as cut off", all)
		}
		if b, err := io.ReadAll(s); err != nil || string(b) != "hello" {
			t.Errorf("%.40q: the site's %q %v", all, b, err)
		}
	}
}

// A site that speaks first or ends the connection is not kept waiting for the
// app, also when that has begun with what could be a request.
func TestSniffSiteFirst(t *testing.T) {
	for _, begun := range []string{"", "GET"} {
		for _, greeting := range []string{"", "220 hello\r\n"} {
			app, proxy := tlsPair(t)
			site, far := tlsPair(t)
			io.WriteString(app, begun)
			time.AfterFunc(50*time.Millisecond, func() {
				io.WriteString(far, greeting)
				far.CloseWrite()
			})
			start := time.Now()
			a, s, is, said := Sniff(proxy, site, nil)
			if took := time.Since(start); is || said != (begun != "") || took > firstLine/2 {
				t.Errorf("%q %q: %v, said %v, took %v", begun, greeting, is, said, took)
			}
			if b, err := io.ReadAll(s); err != nil || string(b) != greeting {
				t.Errorf("%q %q: the site's %q %v", begun, greeting, b, err)
			}
			go func() {
				io.WriteString(app, " x")
				app.CloseWrite()
			}()
			if b, err := io.ReadAll(a); err != nil || string(b) != begun+" x" {
				t.Errorf("%q %q: the app's %q %v", begun, greeting, b, err)
			}
		}
	}
}

// tunnelled is a connection through a tunnel: gVisor's error for a deadline
// is no os.ErrDeadlineExceeded.
type tunnelled struct{ net.Conn }

type tookLong struct{}

func (tookLong) Error() string   { return "i/o timeout" }
func (tookLong) Timeout() bool   { return true }
func (tookLong) Temporary() bool { return true }

func (c tunnelled) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = tookLong{}
	}
	return n, err
}

// tlsPair returns two ends; the client's runs on a Watched.
func tlsPair(t *testing.T) (client, server *tls.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	other, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	client = tls.Client(Watch(tunnelled{raw}), &tls.Config{InsecureSkipVerify: true})
	leaf, err := newTestCA(t).Leaf("site.test")
	if err != nil {
		t.Fatal(err)
	}
	server = tls.Server(other, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	t.Cleanup(func() { client.Close(); server.Close() })
	go client.Handshake()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	return client, server
}

func TestSniffPlain(t *testing.T) {
	const h = "PROPFIND /x HTTP/1.1\r\nHost: a.test\r\n\r\n"
	for _, c := range []struct {
		says []string
		site string
		host string
		ok   bool
	}{
		{says: []string{h}, host: "a.test", ok: true},
		{says: []string{"PROP", h[4:20], h[20:], "body"}, host: "a.test", ok: true},
		{says: []string{"\x16\x03\x01"}},
		{says: []string{"NICK snake\r\n"}},
		{says: []string{"GET / HTTP/2.0\r\n"}},
		{says: []string{"GET / HTTP/1.1\r\n" + strings.Repeat("a", sniffMax+1)}},
		{says: []string{"GET"}, site: "hello"},
	} {
		far, app := net.Pipe()
		site, there := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, s := range c.says {
				io.WriteString(far, s)
			}
			far.Close()
		}()
		if c.site != "" {
			time.AfterFunc(50*time.Millisecond, func() { io.WriteString(there, c.site); there.Close() })
		}
		start := time.Now()
		r, ok, a, s := SniffPlain(tunnelled{app}, tunnelled{site})
		if ok != c.ok || ok && r.Host != c.host || time.Since(start) > firstLine/2 {
			t.Errorf("%.40q: %+v %v after %v", c.says, r, ok, time.Since(start))
		}
		if b, err := io.ReadAll(a); err != nil || string(b) != strings.Join(c.says, "") {
			t.Errorf("%.40q: the app's %.40q %v", c.says, b, err)
		}
		<-done
		if c.site == "" {
			go func() { io.WriteString(there, "later"); there.Close() }()
			c.site = "later"
		}
		if b, err := io.ReadAll(s); err != nil || string(b) != c.site {
			t.Errorf("%.40q: the site's %q %v", c.says, b, err)
		}
	}
}
