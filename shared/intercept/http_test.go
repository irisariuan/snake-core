package intercept

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/intercept/inspect"
	"github.com/irisariuan/snake-core/shared/mitm"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// relayFixture is a site, the relay in front of it and a device's client.
func relayFixture(t *testing.T, proto string, rules []config.ContentRule, hub *inspect.Hub, site http.Handler, lines ...string) *http.Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(site)
	srv.EnableHTTP2 = true
	srv.Config.ReadHeaderTimeout = 300 * time.Millisecond // a connection that nobody uses ends
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca, err := CreateCA(filepath.Join(t.TempDir(), "ca.pem"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	set := inspect.Compile(rules, sitelist.Compile(nil, lines).Actions)
	if config.IsHiss(lines) {
		p := &Proxy{Path: filepath.Join(t.TempDir(), "ca.pem"), Sessions: ruleset.NewSessions()}
		if err := p.Configure(config.MITM{On: true}, map[int]config.Intercept{1: {Hiss: []string{strings.Join(lines, "\n")}, Content: rules}}); err != nil {
			t.Fatal(err)
		}
		set = p.cfg.Load().rulesFor(1, browser, "site.test")
	}
	if hub == nil {
		hub = &inspect.Hub{}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() }) // else srv.Close may wait for ever
			go func() {
				leaf, err := ca.Leaf("site.test")
				if err != nil {
					return
				}
				dev := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{proto}})
				if dev.Handshake() != nil {
					return
				}
				open := func(context.Context) (mitm.AppConn, error) {
					raw, err := net.Dial("tcp", srv.Listener.Addr().String())
					if err != nil {
						return nil, err
					}
					up := tls.Client(mitm.Watch(raw), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
					return up, up.Handshake()
				}
				up, err := open(context.Background())
				if err != nil {
					return
				}
				(&mitm.HTTP{App: dev, Site: up, Proto: proto, Host: "site.test", Blocked: blockedText, Reopen: open,
					Exchange: func() mitm.Exchange {
						return inspect.Begin(func() *inspect.Set { return set }, hub, browser, 7, "site.test", proto, nil)
					}}).Relay()
			}()
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: pool, ServerName: "site.test"},
		ForceAttemptHTTP2:  proto == "h2",
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	if proto != "h2" {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestHTTPRelayRules(t *testing.T) {
	page := strings.Repeat("<p>The price is 100 EUR today.</p>\n", 2000)
	site := http.NewServeMux()
	site.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Proto", r.Proto)
		_, _ = w.Write(gz(page))
	})
	site.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "ua=%s q=%s body=%s", r.Header.Get("User-Agent"), r.URL.RawQuery, b)
	})
	site.HandleFunc("/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "this is classified material")
	})
	site.HandleFunc("/image", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = io.WriteString(w, "100 EUR classified")
	})
	rules := []config.ContentRule{
		{Direction: "download", Where: "body", Pattern: `(\d+) EUR`, Regex: true, Action: "replace", Replace: "$1 USD"},
		{Direction: "download", Where: "body", Pattern: "classified", Action: "block"},
		{Direction: "upload", Where: "body", Pattern: "hunter2", Action: "replace", Replace: "*******"},
		{Direction: "upload", Where: "headers", Pattern: `^user-agent: .*`, Regex: true, Action: "replace", Replace: "user-agent: redacted"},
		{Direction: "upload", Where: "url", Pattern: "/forbidden", Action: "block"},
		{Direction: "upload", Where: "url", Pattern: `track=[^&]*`, Regex: true, Action: "replace", Replace: "track=0"},
	}
	for proto, want := range map[string]string{"h2": "HTTP/2.0", "http/1.1": "HTTP/1.1"} {
		t.Run(proto, func(t *testing.T) {
			hub := &inspect.Hub{}
			hub.After(0)
			c := relayFixture(t, proto, rules, hub, site)
			// A compressed page: rewritten, sent on decompressed.
			res, err := c.Get("https://site.test/page")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || string(body) != strings.ReplaceAll(page, "100 EUR", "100 USD") {
				t.Fatalf("page: err %v, %d bytes, rewritten %v", err, len(body), strings.Contains(string(body), "100 USD"))
			}
			if res.Header.Get("Content-Encoding") != "" || res.Header.Get("X-Proto") != want || res.Proto != want {
				t.Errorf("encoding %q, site saw %q, device saw %q", res.Header.Get("Content-Encoding"), res.Header.Get("X-Proto"), res.Proto)
			}
			// Upload: body, header and address rewritten.
			req, _ := http.NewRequest("POST", "https://site.test/echo?a=1&track=xyz", strings.NewReader("user=bob&password=hunter2&again=HUNTER2"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Browser/9")
			res, err = c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if got := string(body); got != "ua=redacted q=a=1&track=0 body=user=bob&password=*******&again=*******" {
				t.Errorf("echo: %q", got)
			}
			// Blocks: by address (the site is not asked), and in the body.
			res, err = c.Get("https://site.test/forbidden/x")
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("blocked address: %d", res.StatusCode)
			}
			// (A GET that is cut on a used connection is sent again.)
			res, err = c.Post("https://site.test/secret", "text/plain", strings.NewReader("x"))
			if err == nil {
				body, err = io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err == nil && res.StatusCode == 200 {
					t.Errorf("blocked body arrived: %q", body)
				}
				if strings.Contains(string(body), "classified") {
					t.Errorf("the match was passed on: %q", body)
				}
			}
			// Not text: untouched.
			res, err = c.Get("https://site.test/image")
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
			if string(body) != "100 EUR classified" {
				t.Errorf("image: %q", body)
			}
			st := hub.Counters()
			if st.Replaced < 2000+4 || st.Blocked != 2 {
				t.Errorf("counters %+v", st)
			}
			past := hub.After(0).Events
			if len(past) != 5 || past[0].Path != "/page" || past[0].Status != 200 || !past[0].Done || !past[0].Edited || past[2].Blocked != "upload" {
				t.Errorf("events: %+v", past)
			}
		})
	}
}

// TestStalledUpload: an app that stops midway in a blocked upload, and waits
// for the answer, gets it, whether something is kept of the upload or not.
func TestStalledUpload(t *testing.T) {
	rules := []config.ContentRule{{Direction: "upload", Where: "url", Pattern: "/ads", Action: "block"}}
	hub := &inspect.Hub{}
	hub.After(0)
	tr := relayFixture(t, "http/1.1", rules, hub, http.NotFoundHandler()).Transport.(*http.Transport)
	for i, keep := range []bool{true, false, false} {
		hub.SetContent(keep)
		start, most := "\r\n{\"id\":", 4*time.Second
		if i == 2 { // waits before it sends any of it
			start, most = "Expect: 100-continue\r\n\r\n", time.Second
		}
		began := time.Now()
		raw, err := tr.DialContext(t.Context(), "tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		// Go's own client may wait for its body before it shows the answer.
		c := tls.Client(raw, tr.TLSClientConfig)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "POST /ads HTTP/1.1\r\nHost: site.test\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n"+start)
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || res.StatusCode != 403 || !res.Close || time.Since(began) > most {
			t.Errorf("%d: after %v: %+v, %v", i, time.Since(began), res, err)
		}
		_ = c.Close()
	}
}

// The viewer alone has a connection relayed as HTTP, and sees the exchange.
// A rule that only blocks keeps what it matches from the app, in short
// answers and at the end of long ones, and leaves others as they are.
func TestBlockedAnswers(t *testing.T) {
	filler := strings.Repeat("nothing to see here. ", 5000)
	site := http.NewServeMux()
	for path, text := range map[string]string{"/short": "this is classified material", "/long": filler + "classified!", "/fine": filler} {
		site.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"1"`)
			b := []byte(text)
			if r.URL.RawQuery == "gzip" {
				w.Header().Set("Content-Encoding", "gzip")
				b = gz(text)
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Write(b)
		})
	}
	rules := []config.ContentRule{{Direction: "download", Where: "body", Pattern: "classified", Action: "block"}}
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		hub.After(0)
		c := relayFixture(t, proto, rules, hub, site)
		ask := func(path string) (*http.Response, string, error) {
			res, err := c.Post("https://site.test"+path, "", nil) // a GET is sent again when it is cut
			if err != nil {
				return nil, "", err
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			return res, string(b), err
		}
		for _, q := range []string{"", "?gzip"} {
			for _, path := range []string{"/short", "/long"} {
				if _, b, err := ask(path + q); err == nil || strings.Contains(b, "class") {
					t.Errorf("%s %s: %d bytes arrived, %v", proto, path+q, len(b), err)
				}
			}
			res, b, err := ask("/fine" + q)
			if err != nil || b != filler {
				t.Fatalf("%s %s: %d bytes, %v", proto, q, len(b), err)
			}
			length, tag := int64(len(filler)), `"1"`
			if q != "" {
				length, tag = -1, `W/"1"` // sent on decompressed
			}
			if res.ContentLength != length || res.Header.Get("ETag") != tag || res.Header.Get("Content-Encoding") != "" {
				t.Errorf("%s %s: length %d, headers %v", proto, q, res.ContentLength, res.Header)
			}
		}
		if st := hub.Counters(); st.Blocked != 4 {
			t.Errorf("%s: %+v", proto, st)
		}
	}
}

// What a blocked message held can be seen, and the site still gets nothing.
func TestBlockedKept(t *testing.T) {
	const secret = `{"id":7,"note":"classified"}`
	long := strings.Repeat("0123456789", 20000)
	var asked atomic.Int64
	site := http.NewServeMux()
	site.HandleFunc("/ads", func(w http.ResponseWriter, r *http.Request) { asked.Add(1) })
	site.HandleFunc("/fine", func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	site.HandleFunc("/answer", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.RawQuery == "head" {
			w.Header().Set("X-Ad", "1")
		}
		if r.URL.RawQuery == "gzip" {
			b := gz(secret + long[:40000])
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Write(b)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(secret)))
		io.WriteString(w, secret)
		if r.URL.RawQuery == "late" { // the end of the stream
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}
	})
	rules := []config.ContentRule{
		{Direction: "upload", Where: "url", Pattern: "/ads", Action: "block"},
		{Direction: "upload", Where: "body", Pattern: "classified", Action: "block"},
		{Direction: "download", Where: "headers", Pattern: "^x-ad:", Regex: true, Action: "block"},
		{Direction: "download", Where: "body", Pattern: "classified", Action: "block"},
	}
	for _, proto := range []string{"h2", "http/1.1"} {
		t.Run(proto, func(t *testing.T) {
			hub := &inspect.Hub{}
			hub.SetContent(true)
			hub.After(0)
			c := relayFixture(t, proto, rules, hub, site)
			// ended is the first request after the one with this ID that has
			// ended. (An earlier one can change once more.)
			ended := func(after uint64) (inspect.Event, bool) {
				for _, e := range hub.After(0).Events {
					if e.ID > after && e.Done {
						return hub.Event(e.ID)
					}
				}
				return inspect.Event{}, false
			}
			var last uint64
			ask := func(path string, body io.Reader, length int64) (inspect.Event, int) {
				t.Helper()
				status := 0
				req, _ := http.NewRequest("POST", "https://site.test"+path, body)
				req.ContentLength = length
				req.Header.Set("Content-Type", "application/json")
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
					if res, err := c.Do(req); err == nil {
						status = res.StatusCode
						io.Copy(io.Discard, res.Body)
						res.Body.Close()
					}
					for late := time.Now().Add(time.Second); time.Now().Before(late); time.Sleep(5 * time.Millisecond) {
						if ev, ok := ended(last); ok {
							last = ev.ID
							return ev, status
						}
					}
					if body != nil {
						break
					}
					// It took a connection that a blocked answer had ended.
				}
				t.Fatal("not seen: " + path)
				return inspect.Event{}, 0
			}
			ev, status := ask("/ads", strings.NewReader(secret), int64(len(secret)))
			if status != 403 || ev.Blocked != "upload" || ev.ReqBody != secret || ev.ReqCut || ev.Sent != 0 || len(ev.ReqHeaders) == 0 {
				t.Errorf("by address: %d %+v", status, ev)
			}
			if ev, _ = ask("/ads", strings.NewReader(long), int64(len(long))); len(ev.ReqBody) != 64<<10 || !ev.ReqCut {
				t.Errorf("long: %d %v", len(ev.ReqBody), ev.ReqCut)
			}
			if ev, _ = ask("/fine", strings.NewReader(secret), int64(len(secret))); ev.Blocked != "upload" || ev.ReqBody != secret || ev.ReqCut {
				t.Errorf("by body: %+v", ev)
			}
			if ev, status = ask("/answer?head", nil, 0); status != 403 || ev.RespBody != secret || ev.RespCut || len(ev.RespHeaders) == 0 {
				t.Errorf("answer by header: %d %+v", status, ev)
			}
			if ev, _ = ask("/answer", nil, 0); ev.Blocked != "download" || ev.RespBody != secret || ev.RespCut {
				t.Errorf("answer by body: %+v", ev)
			}
			began := time.Now()
			if ev, _ = ask("/answer?late", nil, 0); ev.RespBody != secret || ev.RespCut || time.Since(began) > 2*time.Second {
				t.Errorf("late end: %v %+v", time.Since(began), ev)
			}
			// An upload that stops midway does not hold the app for long,
			// also when nothing is kept of it.
			for _, keep := range []bool{true, false} {
				hub.SetContent(keep)
				for _, length := range []int64{-1, 1000} {
					r, w := io.Pipe()
					began, last := time.Now(), last
					go func() {
						io.WriteString(w, secret)
						// Go 1.26's client waits for its own body, also with
						// the answer there.
						for ok := false; !ok && time.Since(began) < 5*time.Second; _, ok = ended(last) {
							time.Sleep(5 * time.Millisecond)
						}
						io.WriteString(w, strings.Repeat(" ", 1000-len(secret))) // as announced
						w.Close()
					}()
					ev, status := ask("/ads", r, length)
					if status != 403 || keep && (ev.ReqBody != secret || !ev.ReqCut) || time.Since(began) > 4*time.Second {
						t.Errorf("stalled: %v %d %+v", time.Since(began), status, ev)
					}
				}
			}
			hub.SetContent(true)
			// All of a compressed body shows, also behind the match.
			if ev, _ = ask("/answer?gzip", nil, 0); ev.RespBody != secret+long[:40000] || ev.RespCut {
				t.Errorf("gzip: %d %+v", len(ev.RespBody), ev)
			}
			if _, status = ask("/answer?head", nil, 0); status != 403 {
				t.Errorf("afterwards: %d", status)
			}
		})
	}
	if asked.Load() != 0 {
		t.Error("the site got a blocked request")
	}
}

func TestViewer(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	r.want(t, r.trusted(), true) // not HTTP at all: relayed as bytes
	hub := &inspect.Hub{}
	hub.SetContent(true)
	hub.After(0) // a viewer is open
	c := relayFixture(t, "h2", nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	res, err := c.Get("https://site.test/api?x=1")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if l := hub.After(0); len(l.Events) == 1 && l.Events[0].Done {
			ev, _ := hub.Event(l.Events[0].ID)
			if ev.Host != "site.test" || ev.Path != "/api?x=1" || ev.Status != 200 || ev.RespBody != `{"ok":true}` || ev.App.(config.App).Path != browser.Path || len(ev.ReqHeaders) == 0 {
				t.Errorf("event %+v", ev)
			}
			return
		}
		if time.Now().After(end) {
			t.Fatal("the viewer saw nothing")
		}
	}
}

// A stream shows while it goes on, and the app gets each part at once.
func TestViewerStream(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		t.Run(proto, func(t *testing.T) {
			hub := &inspect.Hub{}
			hub.SetContent(true)
			hub.After(0)
			more := make(chan string)
			c := relayFixture(t, proto, nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.(http.Flusher).Flush()
				for s := range more {
					_, _ = io.WriteString(w, s)
					w.(http.Flusher).Flush()
				}
			}))
			defer func() {
				if more != nil {
					close(more)
				}
			}()
			res, err := c.Get("https://site.test/events")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			until := func(what string, ok func(inspect.Event) bool) {
				t.Helper()
				for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					var ev inspect.Event
					if l := hub.After(0); len(l.Events) == 1 {
						if ev, _ = hub.Event(l.Events[0].ID); ok(ev) {
							return
						}
					}
					if time.Now().After(end) {
						t.Fatalf("%s: %+v", what, ev)
					}
				}
			}
			until("before anything came", func(e inspect.Event) bool { return e.Stream && e.Status == 200 && !e.Done })
			for i, all := 0, ""; i < 2; i++ {
				part := fmt.Sprintf("data: %d\n\n", i)
				all += part
				more <- part
				b := make([]byte, len(part))
				if _, err := io.ReadFull(res.Body, b); err != nil || string(b) != part {
					t.Fatalf("%q %v", b, err)
				}
				until("while it goes on", func(e inspect.Event) bool { return e.RespBody == all && !e.Done })
			}
			close(more)
			more = nil
			_, _ = io.Copy(io.Discard, res.Body)
			until("its end", func(e inspect.Event) bool { return e.Done && e.Stream && e.RespBody == "data: 0\n\ndata: 1\n\n" })
		})
	}
}

// Rules reach the connections they are for through Intercept.
func TestRulesOfInterceptedConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "the price is 100 EUR")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	r := newRig(t, &site{ln: srv.Listener, roots: roots}, everywhere{Sites: []string{"*"}, Rules: []config.ContentRule{
		{Direction: "download", Where: "body", Pattern: "EUR", Action: "replace", Replace: "USD", Apps: []string{browser.Path}}}})
	get := func() string {
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: r.trusted()},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("tcp", r.ln.Addr().String()) }}
		defer tr.CloseIdleConnections()
		res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://example.com/")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.Proto + " " + string(b)
	}
	if got := get(); got != "HTTP/2.0 the price is 100 USD" {
		t.Errorf("%q", got)
	}
	r.app = config.App{Path: "/bin/curl"}
	if got := get(); got != "HTTP/2.0 the price is 100 EUR" {
		t.Errorf("another app: %q", got)
	}
}

// When the site ends an idle connection, the app's ends too: a request sent
// on it would fail.
func TestSiteEndsIdleConnection(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		var mu sync.Mutex
		var conns []net.Conn
		c := relayFixture(t, proto, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			conns = append(conns, r.Context().Value(connKey{}).(net.Conn))
			mu.Unlock()
			io.WriteString(w, "ok")
		}))
		ended := make(chan struct{})
		tr := c.Transport.(*http.Transport)
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
			c, err := dial(ctx, n, a)
			w := mitm.Watch(c)
			w.Then(func() { close(ended) })
			return w, err
		}
		res, err := c.Get("https://site.test/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		mu.Lock()
		conns[0].Close()
		mu.Unlock()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the app's connection stays", proto)
		}
	}
}

type connKey struct{}

// An Upgrade (WebSocket over HTTP/1.1) is relayed as bytes after the
// handshake, both ways, until either side ends.
func TestHTTPRelayUpgrade(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "echo") {
			http.Error(w, "no upgrade", 400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 64)
		for {
			n, err := rw.Read(buf)
			if n > 0 {
				_, _ = c.Write(bytes.ToUpper(buf[:n]))
			}
			if err != nil {
				return
			}
		}
	})
	rules := []config.ContentRule{{Direction: "download", Where: "body", Pattern: "ping", Action: "block"}}
	c := relayFixture(t, "http/1.1", rules, nil, site)
	req, _ := http.NewRequest("GET", "https://site.test/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	res, err := c.Transport.RoundTrip(req) // a client with a timeout hides the stream
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", res.StatusCode)
	}
	rwc, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("no stream after the upgrade")
	}
	defer rwc.Close()
	for _, msg := range []string{"ping", "second message"} {
		if _, err := rwc.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(rwc, buf); err != nil || string(buf) != strings.ToUpper(msg) {
			t.Fatalf("echo of %q: %q, %v", msg, buf, err)
		}
	}
}

// rulesRig is a rig in front of a site over HTTP.
func rulesRig(t *testing.T, protos []string, c everywhere, h http.HandlerFunc, more ...func(*http.Server)) (*rig, *http.Client) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{NextProtos: protos}
	srv.EnableHTTP2 = protos[0] == "h2"
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	for _, f := range more {
		f(srv.Config)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c.Sites = append([]string{"*"}, c.Sites...)
	r := newRig(t, &site{ln: srv.Listener, roots: roots}, c)
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: r.trusted()},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("tcp", r.ln.Addr().String()) }}
	t.Cleanup(tr.CloseIdleConnections)
	return r, &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func body(t *testing.T, c *http.Client) (string, error) {
	t.Helper()
	res, err := c.Get("https://example.com/")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

// An answer that ends with its connection is not whole when that was cut.
func TestCutOffAnswer(t *testing.T) {
	for _, action := range []string{"record", "replace"} {
		for _, cut := range []bool{false, true} {
			_, c := rulesRig(t, []string{"http/1.1"}, everywhere{Rules: []config.ContentRule{
				{Direction: "download", Where: "body", Pattern: "half", Action: action, Replace: "part"}}},
				func(w http.ResponseWriter, r *http.Request) {
					conn, _, _ := w.(http.Hijacker).Hijack()
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nthe first half")
					if cut {
						conn.(*tls.Conn).NetConn().Close()
					} else {
						conn.Close()
					}
				})
			if b, err := body(t, c); (err != nil) != cut || !cut && b != map[string]string{"record": "the first half", "replace": "the first part"}[action] {
				t.Errorf("%s, cut %v: %q %v", action, cut, b, err)
			}
		}
	}
}

// A site may answer before it has the whole upload: the app gets all of that
// answer, though nothing more is sent.
func TestAnswerBeforeUpload(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusFound, http.StatusRequestEntityTooLarge} {
		r, c := rulesRig(t, []string{"h2"}, everywhere{On: true, Rules: []config.ContentRule{
			{Direction: "download", Where: "body", Pattern: "enough", Action: "replace", Replace: "all"}}}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(status)
			io.WriteString(w, "enough")
		})
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		more, app := io.Pipe()
		defer app.Close()
		req, _ := http.NewRequest("POST", "https://example.com/", more)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(status, err)
		}
		b, err := io.ReadAll(res.Body)
		if res.Body.Close(); err != nil || string(b) != "all" || res.StatusCode != status || r.Status().Intercepted != 1 {
			t.Errorf("%d: %d %q %v %+v", status, res.StatusCode, b, err, r.Status())
		}
	}
}

// New rules count for connections that are open already.
func TestRulesChange(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		r, c := rulesRig(t, []string{proto}, everywhere{}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"1"`)
			io.WriteString(w, "100 EUR")
		})
		want := func(what, want string, opened uint64) {
			t.Helper()
			b, err := body(t, c)
			if err != nil || b != want || r.Status().Intercepted != opened {
				t.Fatalf("%s, %s: %q %v, %d connections", proto, what, b, err, r.Status().Intercepted)
			}
		}
		set := func(on bool, to string) {
			t.Helper()
			m := everywhere{On: on, Sites: []string{"*"}}
			if to != "" {
				m.Rules = []config.ContentRule{{Direction: "download", Where: "body", Pattern: "EUR", Action: "replace", Replace: to}}
			}
			if err := r.Configure(m.with(nil)); err != nil {
				t.Fatal(err)
			}
		}
		over := func(what string) {
			t.Helper()
			r.wait(t, proto+", "+what, func(s Status) bool { return s.Active == 0 })
		}
		want("no rule", "100 EUR", 1)
		want("no rule", "100 EUR", 1)
		set(true, "USD")
		over("one relayed as bytes is ended")
		c.CloseIdleConnections() // it may not have seen that yet
		want("a rule", "100 USD", 2)
		set(true, "GBP")
		want("another rule", "100 GBP", 2)
		set(true, "")
		want("the rule is gone", "100 EUR", 2)
		set(false, "")
		over("switched off")
	}
}

// The lines of the list of sites that do something with the traffic.
func TestRelaySiteActions(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "%s: the old text, secret=%v", r.URL.Path, r.URL.Path == "/hidden")
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		c := relayFixture(t, proto, nil, nil, site, "drop:site.test/ads", `replace:*;text:"the old";to:"a new"`, "drop:~site;text:secret=true",
			"drop:other.test", `drop[in=upload;part=headers]:site.test;text:"x-bad: "`)
		get := func(path, header string) string {
			t.Helper()
			req, _ := http.NewRequest("GET", "https://site.test"+path, nil)
			if header != "" {
				req.Header.Set(header, "1")
			}
			resp, err := c.Do(req)
			if err != nil {
				return "error"
			}
			defer func() { _ = resp.Body.Close() }()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				return "error"
			}
			return string(b)
		}
		if got := get("/page", ""); got != "/page: a new text, secret=false" {
			t.Errorf("%s: %q", proto, got)
		}
		for _, r := range [][2]string{{"/ads/1", ""}, {"/hidden", ""}, {"/page", "X-Bad"}} {
			if got := get(r[0], r[1]); strings.Contains(got, "text, secret") {
				t.Errorf("%s: %v got through: %q", proto, r, got)
			}
		}
	}
}
