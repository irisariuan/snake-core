package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	held "github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/intercept/inspect"
	"github.com/irisariuan/snake-core/shared/sni"
)

// ask sends a request and returns the answer with its body.
func ask(t *testing.T, c *http.Client, method, url, text string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, url, err)
		return &http.Response{Header: http.Header{}}, ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Errorf("%s %s: %v", method, url, err)
	}
	return resp, string(b)
}

// Some requests are answered by lines, the others by the site.
func TestFakeSome(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "site "+r.Method+" "+r.URL.Path+" "+string(b))
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		hub.After(0)
		c := relayFixture(t, proto, nil, hub, site,
			"drop:site.test/both",
			`fake[status=418;header="X-A: 1";header="Set-Cookie: a=1; Path=/"]:site.test/api;body:'{"ok":true}'`,
			"fake[method=POST]:site.test/form;text:id=7;body:seven",
			"fake[status=204]:site.test/none",
			"fake[delay=80ms]:site.test/slow;body:slow",
			`fake[vars=true;type=text/html]:site.test/vars;body:"<a href='{url}'>{method} {host} {path} {query}</a>"`,
			"fake:site.test/both;body:never",
			"replace:*;text:EUR;to:USD",
			`fake:site.test/euro;body:"1 EUR"`)
		get := func(method, path, text, want string) *http.Response {
			t.Helper()
			resp, got := ask(t, c, method, "https://site.test"+path, text)
			if got != want {
				t.Errorf("%s %s %s: %q, want %q", proto, method, path, got, want)
			}
			if text != "" {
				// On a busy machine net/http closes a connection whose upload it
				// saw end late, also the one to the site. The next request would
				// fail, or be sent and counted twice.
				c.CloseIdleConnections()
			}
			return resp
		}
		if r := get("GET", "/api/x", "", `{"ok":true}`); r.StatusCode != 418 || r.Header.Get("X-A") != "1" || r.Header.Get("Set-Cookie") != "a=1; Path=/" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" || r.ContentLength != 11 {
			t.Errorf("%s: %+v", proto, r)
		}
		if r := get("HEAD", "/api", "", ""); r.StatusCode != 418 || r.Header.Get("Content-Length") != "11" {
			t.Errorf("%s: HEAD %+v", proto, r)
		}
		get("POST", "/form", "a=1&id=7", "seven")
		get("POST", "/form", "a=1&id=8", "site POST /form a=1&id=8") // the site gets the whole body
		get("PUT", "/form", "id=7", "site PUT /form id=7")
		if r := get("GET", "/none", "", ""); r.StatusCode != 204 || r.Header.Get("Content-Length") != "" {
			t.Errorf("%s: %+v", proto, r)
		}
		start := time.Now()
		get("GET", "/slow", "", "slow")
		if d := time.Since(start); d < 80*time.Millisecond {
			t.Errorf("%s: after %v", proto, d)
		}
		get("GET", "/vars/%3Cb%3E'?q='<script>", "", "<a href='https://site.test/vars/%3Cb%3E%27?q=%27%3Cscript%3E'>GET site.test /vars/%3Cb%3E%27 q=%27%3Cscript%3E</a>")
		get("GET", "/vars?a&apos;", "", "<a href='https://site.test/vars?a&amp;apos;'>GET site.test /vars a&amp;apos;</a>")
		get("GET", "/both", "", blockedText)
		get("GET", "/euro", "", "1 EUR") // the answer is as written
		get("GET", "/apis", "", "site GET /apis ")
		if n := hub.Counters().Faked; n != 8 {
			t.Errorf("%s: %d counted", proto, n)
		}
	}
}

// A request whose body goes on until it is answered is not waited for.
func TestFakeOpenBody(t *testing.T) {
	c := relayFixture(t, "h2", nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site") }),
		"fake:site.test/q;text:zzz;body:x", "fake:site.test/a;body:\"made up\"")
	for path, want := range map[string]string{"/q": "site", "/a": "made up"} {
		pr, pw := io.Pipe()
		go func() { _, _ = io.WriteString(pw, "{}\n") }()
		req, _ := http.NewRequest("POST", "https://site.test"+path, pr)
		req.Header.Set("Content-Type", "application/x-ndjson")
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if b, _ := io.ReadAll(resp.Body); string(b) != want {
			t.Errorf("%s: %q", path, b)
		}
		_ = resp.Body.Close()
		_ = pw.Close()
	}
}

// The text is looked for also in a body of no known length.
func TestFakeUnsized(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		c := relayFixture(t, proto, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
		}), "fake[part=body]:site.test;text:id=7;body:\"made up\"")
		long := strings.Repeat("a=1&", 200<<10)
		for text, want := range map[string]string{"a=1&id=7": "made up", "a=1&id=8": "a=1&id=8", long: long} {
			resp, err := c.Post("https://site.test/", "text/plain", io.MultiReader(strings.NewReader(text)))
			if err != nil {
				t.Errorf("%s: %v", proto, err)
				continue
			}
			if b, err := io.ReadAll(resp.Body); err != nil || string(b) != want {
				t.Errorf("%s: %d bytes, want %d: %v", proto, len(b), len(want), err)
			}
			_ = resp.Body.Close()
		}
	}
}

// A pause that comes while a connection is being set up ends it too.
func TestFakePausedMeanwhile(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{Sites: []string{"fake:all.example;body:all"}})
	near, far := net.Pipe()
	defer func() { _ = near.Close() }()
	go func() {
		_, _, _ = r.Intercept(Request{App: r.app, Ended: r.Ended(), Name: "all.example", Client: far, Began: func() uint64 { r.EndFakes(); return 0 }})
	}()
	_ = near.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Client(near, &tls.Config{ServerName: "all.example", RootCAs: r.trusted()})
	for range 3 {
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: all.example\r\n\r\n"); err != nil {
			return
		}
		b := make([]byte, 1024)
		if _, err := c.Read(b); err != nil {
			return
		}
	}
	t.Error("it goes on")
}

// One failed handshake does not keep the site away for long.
func TestFakeSiteBack(t *testing.T) {
	r, c := rulesRig(t, []string{"h2", "http/1.1"}, everywhere{}, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site") })
	now := time.Now()
	var add atomic.Int64
	r.now = func() time.Time { return now.Add(time.Duration(add.Load())) }
	if err := r.Configure(everywhere{On: true, Sites: []string{"fake:example.com/api;body:\"made up\""}}.with(nil)); err != nil {
		t.Fatal(err)
	}
	r.letPass(keyOf(r.app, "example.com"), pass{app: r.app, site: true, brief: true}, fakeSiteFor)
	if resp, _ := ask(t, c, "GET", "https://example.com/", ""); resp.StatusCode != 502 {
		t.Errorf("%d", resp.StatusCode)
	}
	if _, b := ask(t, c, "GET", "https://example.com/api", ""); b != "made up" {
		t.Errorf("%q", b)
	}
	add.Store(int64(fakeSiteFor))
	c.CloseIdleConnections()
	if _, b := ask(t, c, "GET", "https://example.com/", ""); b != "site" {
		t.Errorf("%q", b)
	}
	// Noted before there was a line, it is tried at once.
	r.letPass(keyOf(r.app, "example.com"), pass{app: r.app, site: true}, badSiteFor)
	c.CloseIdleConnections()
	if _, b := ask(t, c, "GET", "https://example.com/", ""); b != "site" {
		t.Errorf("%q", b)
	}
}

// A site that wants a certificate of the app is left to the app, unless it is
// not needed at all.
func TestFakeClientCert(t *testing.T) {
	s := newSite(t, func(c *tls.Config) { c.ClientAuth = tls.RequestClientCert })
	r := newRig(t, s, everywhere{Sites: []string{"fake:secret.example/api"}})
	for range 2 {
		r.want(t, s.roots, false)
	}
	if err := r.Configure(everywhere{On: true, Sites: []string{"fake:secret.example;body:all"}}.with(nil)); err != nil {
		t.Fatal(err)
	}
	if _, b := ask(t, through(t, r, r.ln.Addr().String(), true), "GET", "https://secret.example/", ""); b != "all" {
		t.Errorf("%q", b)
	}
}

// Connections without a site end with the lines, and when Snake is paused.
func TestFakesEnd(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{Sites: []string{"fake:all.example;body:all"}})
	for _, h2 := range []bool{true, false} {
		c := alone(t, r, h2)
		for _, end := range []func(){r.EndFakes, func() { _ = r.Configure(everywhere{On: true, Sites: []string{"all.example"}}.with(nil)) }} {
			if _, b := ask(t, c, "GET", "https://all.example/", ""); b != "all" {
				t.Errorf("%q", b)
			}
			r.wait(t, "open", func(s Status) bool { return s.Active == 1 })
			end()
			r.wait(t, "ended", func(s Status) bool { return s.Active == 0 })
			c.CloseIdleConnections()
			_ = r.Configure(everywhere{On: true, Sites: []string{"fake:all.example;body:all"}}.with(nil))
		}
	}
}

// alone is a client whose connections are answered by lines, with no
// connection to a site.
func alone(t *testing.T, r *rig, h2 bool) *http.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				h, _, in := sni.TCPHello(c)
				if up, done, err := r.Intercept(Request{App: r.app, Ended: r.Ended(), Name: h.ServerName, ALPN: h.ALPN, Client: in}); !done || up != nil {
					t.Errorf("%s: done %v, up %v, %v", h.ServerName, done, up, err)
				}
			}()
		}
	}()
	return through(t, r, ln.Addr().String(), h2)
}

func through(t *testing.T, r *rig, addr string, h2 bool) *http.Client {
	t.Helper()
	tr := &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{RootCAs: r.trusted()},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("tcp", addr) }}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// No site is needed for what the lines answer. Any other request is told so,
// and the connection ends: the next one tries the site again.
func TestFakeWithoutSite(t *testing.T) {
	s := newSite(t, nil)
	r := newRig(t, s, everywhere{Sites: []string{"rewrite:gone.example/v1;to:other.example", "fake:gone.example/api;body:\"made up\"", "fake:all.example;body:all"}})
	for _, h2 := range []bool{true, false} {
		c := alone(t, r, h2)
		for _, path := range []string{"/", "/v1/a", "/"} {
			if resp, b := ask(t, c, "GET", "https://gone.example/api", ""); b != "made up" || (resp.ProtoMajor == 2) != h2 {
				t.Errorf("%q %v", b, resp.Proto)
			}
			if _, b := ask(t, c, "GET", "https://all.example/x", ""); b != "all" {
				t.Errorf("%q", b)
			}
			if resp, b := ask(t, c, "GET", "https://gone.example"+path, ""); resp.StatusCode != 502 || b != noSiteText {
				t.Errorf("%d %q", resp.StatusCode, b)
			}
			r.wait(t, "the connection ends", func(s Status) bool { return s.Active <= 1 }) // all.example's stays
		}
		c.CloseIdleConnections()
	}
	for name, want := range map[string][2]bool{"gone.example": {true, false}, "all.example": {true, true}, "x.all.example": {true, true}, "other.example": {}, "": {}} {
		if some, all := r.Fakes(r.app, 0, name); some != want[0] || all != want[1] {
			t.Errorf("%q: %v %v", name, some, all)
		}
	}
	if len(s.states()) != 0 {
		t.Error("the site was reached")
	}
	if up, done, err := r.Intercept(Request{App: r.app, Ended: r.Ended(), Name: "other.example", ALPN: []string{"h2"}}); up != nil || done || err != nil {
		t.Errorf("no line for it: %v %v %v", up, done, err)
	}
	if up, done, err := r.Intercept(Request{App: r.app, Ended: r.Ended(), Name: "all.example", ALPN: []string{"imap"}}); up != nil || done || err != nil {
		t.Errorf("another protocol: %v %v %v", up, done, err)
	}
}

// A site whose certificate is not valid is never passed on, only what the
// lines say, also on the connections after.
func TestFakeBadSite(t *testing.T) {
	s := newSite(t, nil) // its certificate is for another name
	r := newRig(t, s, everywhere{Sites: []string{"fake:wrong.example/api;body:\"made up\""}})
	c := through(t, r, r.ln.Addr().String(), true)
	for range 3 {
		if _, b := ask(t, c, "GET", "https://wrong.example/api", ""); b != "made up" {
			t.Errorf("%q", b)
		}
		if resp, _ := ask(t, c, "GET", "https://wrong.example/", ""); resp.StatusCode != 502 {
			t.Errorf("%d", resp.StatusCode)
		}
	}
}

// While fake: lines answer without the site, an app is still answered
// without the site's keys: with them it would hide the name, and no line
// would count.
func TestFakeStripsKeys(t *testing.T) {
	answer := httpsRecord(t, configList(echKey(t, 1, publicName)))
	for line, want := range map[string]bool{"fake:" + secretName + "/api": true, "fake:" + secretName: true, secretName: false} {
		r := newRig(t, newSite(t, nil), everywhere{OpenECH: true, Sites: []string{line}})
		r.letPass(keyOf(r.app, secretName), pass{app: r.app, site: true, brief: true}, time.Minute)
		if got := !bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
}

// A request that waited is answered by its line too, also when the person gave
// it the line's address, and the next one has a site to go to.
func TestFakeHeld(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		hub.SetContent(true)
		hub.After(0)
		c := relayFixture(t, proto, nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site") }), "fake[vars=true]:site.test/a;body:'line {path}'")
		for _, k := range []struct{ path, to, want string }{
			{"/a", "", "line /a"}, {"/b", "", "site"}, {"/a/stop", "", blockedText}, {"/b", "/a/x", "line /a/x"}, {"/a", "/b", "site"},
		} {
			if err := hub.Hold([]string{"site.test"}, ""); err != nil {
				t.Fatal(err)
			}
			go func() {
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
					for _, ev := range hub.After(0).Events {
						if ev.Held != "waiting" {
							continue
						}
						a := held.Answer{Stop: k.want == blockedText}
						if d, err := hub.Draft(ev.ID); err == nil && k.to != "" {
							d.URL = "https://site.test" + k.to
							a.Draft = &d
						}
						if err := hub.LetGo(ev.ID, a); err != nil {
							t.Error(err)
						}
						return
					}
				}
			}()
			if _, got := ask(t, c, "POST", "https://site.test"+k.path, "x"); got != k.want {
				t.Errorf("%s %+v: %q", proto, k, got)
			}
			if err := hub.Hold(nil, ""); err != nil {
				t.Fatal(err)
			}
			if _, got := ask(t, c, "POST", "https://site.test/c", "x"); got != "site" {
				t.Errorf("%s after %+v: %q", proto, k, got)
			}
		}
	}
}
