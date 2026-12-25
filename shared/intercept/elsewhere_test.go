package intercept

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/mitm"
)

// otherWay leads to the other site of a test, which answers as www.example.com.
type otherWay struct {
	addr  string
	dials atomic.Int32
	mu    sync.Mutex
	err   error
	names []string
}

func (w *otherWay) Dial(_ context.Context, _ config.App, name string, port uint16) (net.Conn, Led, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.names = append(w.names, name)
	if w.err != nil || port != 443 {
		return nil, Led{}, w.err
	}
	w.dials.Add(1)
	c, err := net.Dial("tcp", w.addr)
	return c, Led{}, err
}

func (w *otherWay) Asker(config.App, string) Ask { return nil }

func (w *otherWay) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = err
}

// elsewhereRig is example.com with a line that leads /v1 to /v2 of www.example.com.
// The answer says which name each got the request by.
func elsewhereRig(t *testing.T, protos []string, h http.HandlerFunc, lines ...string) (*rig, *http.Client, *otherWay) {
	r, c := rulesRig(t, protos, everywhere{Sites: append([]string{"rewrite:example.com/v1;to:www.example.com/v2"}, lines...)}, h)
	w := &otherWay{addr: r.s.ln.Addr().String()}
	r.more = func(q *Request) { q.Elsewhere = w }
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return r, c, w
}

func TestElsewhere(t *testing.T) {
	for _, protos := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
		t.Run(protos[0], func(t *testing.T) {
			var mu sync.Mutex
			var got []*http.Request
			r, c, way := elsewhereRig(t, protos, func(w http.ResponseWriter, req *http.Request) {
				b, _ := io.ReadAll(req.Body)
				mu.Lock()
				got = append(got, req)
				mu.Unlock()
				w.Header().Set("Link", "</a.css>; rel=preload")
				w.Header().Set("Set-Cookie", "early=1")
				if req.Host == "www.example.com" {
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.Header().Set("Set-Cookie", "id=1")
				w.Header().Set("Strict-Transport-Security", "max-age=99")
				w.Header().Set("Location", "/v2/next")
				io.WriteString(w, req.Host+req.URL.RequestURI()+" "+string(b))
			}, `header:example.com/v1;add:"X-Key: mine"`)
			r.Hub.SetContent(true)
			r.Hub.After(0)
			ask := func(path string) (*http.Response, string) {
				t.Helper()
				req, _ := http.NewRequest("POST", "https://example.com"+path, strings.NewReader("z"))
				for k, v := range map[string]string{"Cookie": "a=1", "Authorization": "Basic x", "Origin": "https://example.com", "Referer": "https://example.com/private"} {
					req.Header.Set(k, v)
				}
				res, err := c.Do(req)
				if err != nil {
					t.Fatalf("%v %+v", err, r.Hub.After(0).Events)
				}
				defer res.Body.Close()
				b, _ := io.ReadAll(res.Body)
				return res, string(b)
			}
			for range 3 {
				res, s := ask("/v1/a?q=1")
				if s != "www.example.com/v2/a?q=1 z" || res.Header.Get("Set-Cookie")+res.Header.Get("Strict-Transport-Security") != "" || res.Header.Get("Location") != "https://example.com/v1/next" {
					t.Fatalf("%q %v", s, res.Header)
				}
				req := got[len(got)-1]
				if h := req.Header; h.Get("Cookie")+h.Get("Authorization") != "" || h.Get("Origin") != "https://www.example.com" || h.Get("Referer") != "https://www.example.com/" || h.Get("X-Key") != "mine" {
					t.Fatalf("sent %v", h)
				}
			}
			if n := way.dials.Load(); n != 1 {
				t.Errorf("%d connections", n)
			}
			// The rest stays with the site.
			if res, s := ask("/v10/a"); s != "example.com/v10/a z" || res.Header.Get("Set-Cookie") == "" || got[len(got)-1].Header.Get("Cookie") != "a=1" {
				t.Errorf("%q %v", s, res.Header)
			}
			for _, e := range r.Hub.After(0).Events {
				e, _ = r.Hub.Event(e.ID)
				if e.Path == "/v1/a?q=1" && (e.Host != "example.com" || e.To != "www.example.com" || e.Address() != "https://www.example.com/v2/a?q=1" || e.Request(false).URL != e.Address() || e.Request(true).URL != "https://example.com/v1/a?q=1" ||
					!slices.Contains(e.Before.ReqHeaders, "cookie: a=1") || !slices.Contains(e.Before.RespHeaders, "set-cookie: id=1")) {
					t.Errorf("%+v %+v", e, e.Before)
				}
			}
		})
	}
}

// What does not reach the other site reaches nobody.
func TestElsewhereFails(t *testing.T) {
	var asked atomic.Int32
	r, c, way := elsewhereRig(t, []string{"h2", "http/1.1"}, func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		io.WriteString(w, "ok")
	}, "rewrite:example.com/wrong;to:other.test/x")
	fails := func(path string) {
		t.Helper()
		if res, err := c.Get("https://example.com" + path); err == nil {
			res.Body.Close()
			t.Errorf("%s: %v", path, res.Status)
		}
		if n := asked.Load(); n != 0 {
			t.Errorf("%s: %d requests", path, n)
		}
	}
	fails("/wrong/a") // its certificate is not that of other.test
	way.fail(errors.New("blocked"))
	fails("/v1/a")
	r.more = nil // the program has no way there
	c.CloseIdleConnections()
	fails("/v1/a")
}

func TestElsewhereSocket(t *testing.T) {
	r, _, way := elsewhereRig(t, []string{"h2", "http/1.1"}, func(w http.ResponseWriter, req *http.Request) {
		if req.Host != "www.example.com" || req.Header.Get("Sec-WebSocket-Key") == "" {
			t.Errorf("%s %v", req.Host, req.Header)
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
		io.Copy(c, b)
	})
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted(), NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET /v1/s HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: test\r\nSec-WebSocket-Key: a\r\n\r\n")
	b := bufio.NewReader(c)
	if res, err := http.ReadResponse(b, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols || way.dials.Load() != 1 {
		t.Fatalf("%v %v", res, err)
	}
	io.WriteString(c, "ping")
	if s, err := io.ReadAll(io.LimitReader(b, 4)); string(s) != "ping" {
		t.Fatalf("%q %v", s, err)
	}
	r.Configure(config.MITM{}, nil) // it ends with interception
	if _, err := b.ReadByte(); err != io.EOF && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("goes on: %v", err)
	}
}

// A paused request shows where it goes, and can only go there.
func TestElsewhereHeld(t *testing.T) {
	r, c, _ := elsewhereRig(t, []string{"h2", "http/1.1"}, func(w http.ResponseWriter, req *http.Request) {
		io.WriteString(w, req.Host+req.URL.RequestURI())
	})
	r.Hub.SetContent(true)
	r.Hub.After(0)
	if err := r.Hub.Hold([]string{"example.com"}, ""); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		res, err := c.Get("https://example.com/v1/a")
		if err != nil {
			got <- err.Error()
			return
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		got <- string(b)
	}()
	var id uint64
	for end := time.Now().Add(5 * time.Second); id == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
		for _, e := range r.Hub.After(0).Events {
			if e.Held == inspect.HeldWaiting {
				id = e.ID
			}
		}
	}
	d, err := r.Hub.Draft(id)
	if err != nil || d.URL != "https://www.example.com/v2/a" {
		t.Fatalf("%+v %v", d, err)
	}
	d.URL = "https://example.com/v2/b"
	if r.Hub.LetGo(id, inspect.Answer{Draft: &d}) == nil {
		t.Error("it can go back")
	}
	d.URL = "https://www.example.com/v2/b"
	if err := r.Hub.LetGo(id, inspect.Answer{Draft: &d}); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != "www.example.com/v2/b" {
		t.Errorf("%q", s)
	}
	if e, _ := r.Hub.Event(id); e.Address() != "https://www.example.com/v2/b" || e.Request(true).URL != "https://example.com/v1/a" {
		t.Errorf("%+v %+v", e, e.Before)
	}
}

// Requests at once share the connection that the first of them opens.
func TestElsewhereAtOnce(t *testing.T) {
	_, c, way := elsewhereRig(t, []string{"h2", "http/1.1"}, func(w http.ResponseWriter, req *http.Request) { time.Sleep(20 * time.Millisecond) })
	if res, err := c.Get("https://example.com/"); err != nil {
		t.Fatal(err)
	} else {
		res.Body.Close()
	}
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			res, err := c.Get("https://example.com/v1/a")
			if err != nil {
				t.Error(err)
				return
			}
			res.Body.Close()
		})
	}
	all.Wait()
	if n := way.dials.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// A WebSocket that was led to another site ends with the line that led it.
func TestElsewhereSocketEnds(t *testing.T) {
	r, _, _ := elsewhereRig(t, []string{"http/1.1"}, func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
		io.Copy(c, c)
	})
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted(), NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET /v1/s HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
	in := bufio.NewReader(c)
	if res, err := http.ReadResponse(in, nil); err != nil || res.StatusCode != 101 {
		t.Fatal(res, err)
	}
	echo := func() error {
		io.WriteString(c, "ping\n")
		_, err := in.ReadString('\n')
		return err
	}
	configure := func(lines ...string) {
		if err := r.Configure(everywhere{On: true, Sites: append([]string{"*"}, lines...)}.with(nil)); err != nil {
			t.Fatal(err)
		}
	}
	configure("rewrite:example.com/v1;to:www.example.com/v3", "drop:example.com/x")
	if err := echo(); err != nil {
		t.Errorf("with a line that still leads there: %v", err)
	}
	configure("rewrite:example.com/v1;to:other.test")
	if echo() == nil {
		t.Error("goes on without the line")
	}
}

// The connection to the site itself may have ended while all requests went
// elsewhere: the next one that is for it gets another.
func TestElsewhereThenSite(t *testing.T) {
	was := mitm.UnusedFor
	mitm.UnusedFor = 100 * time.Millisecond
	t.Cleanup(func() { mitm.UnusedFor = was })
	for _, line := range []string{"rewrite:example.com/v1;to:www.example.com/v2", "fake:example.com/v1;body:hi"} {
		r, c := rulesRig(t, []string{"http/1.1"}, everywhere{Sites: []string{line}}, func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, req.Host) },
			func(s *http.Server) { s.ReadHeaderTimeout = 200 * time.Millisecond })
		r.more = func(q *Request) { q.Elsewhere = &otherWay{addr: r.s.ln.Addr().String()} }
		for _, path := range []string{"/v1/a", "/other"} {
			res, err := c.Post("https://example.com"+path, "text/plain", strings.NewReader("x"))
			if err != nil {
				t.Fatalf("%s: %s: %v", line, path, err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if path == "/other" && string(b) != "example.com" {
				t.Errorf("%s: %q", line, b)
			}
			time.Sleep(500 * time.Millisecond)
		}
	} // A WebSocket too, which then has a connection of its own.
	r, _ := rulesRig(t, []string{"http/1.1"}, everywhere{Sites: []string{"fake:example.com/v1;body:hi"}}, func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
		io.Copy(c, c)
	})
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: r.trusted(), NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	in := bufio.NewReader(c)
	io.WriteString(c, "GET /v1/a HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if res, err := http.ReadResponse(in, nil); err != nil {
		t.Fatal(err)
	} else {
		io.Copy(io.Discard, res.Body)
	}
	time.Sleep(200 * time.Millisecond)
	io.WriteString(c, "GET /s HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n")
	if res, err := http.ReadResponse(in, nil); err != nil || res.StatusCode != 101 {
		t.Fatal(res, err)
	}
	io.WriteString(c, "ping\n")
	if s, err := in.ReadString('\n'); s != "ping\n" {
		t.Fatalf("%q %v", s, err)
	}
	r.Configure(config.MITM{}, nil)
	if _, err := in.ReadByte(); err != io.EOF && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("goes on: %v", err)
	}
}
