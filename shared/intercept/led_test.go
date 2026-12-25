package intercept

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

// A redirect: rule leads old.test to a site that is only example.com.
func TestLedSite(t *testing.T) {
	for _, protos := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
		var got http.Request
		r, c := rulesRig(t, protos, everywhere{}, func(w http.ResponseWriter, req *http.Request) {
			got = *req
			h := w.Header()
			h.Set("Location", "https://example.com/in?next=https://example.com/")
			h.Add("Set-Cookie", "a=1; Domain=.example.com; Path=/; Secure")
			h.Add("Set-Cookie", "b=2; Path=/")
			h.Set("Strict-Transport-Security", "max-age=99")
			h.Set("Alt-Svc", `h3=":443"`)
			w.WriteHeader(http.StatusFound)
			io.WriteString(w, "hello from "+req.Host)
		})
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		set := func(line string) {
			t.Helper()
			if err := r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {line}})); err != nil {
				t.Fatal(err)
			}
			c.CloseIdleConnections()
		}
		ask := func(name string) (*http.Response, string, error) {
			req, _ := http.NewRequest("POST", "https://"+name+"/x?y=1", strings.NewReader("z"))
			req.Header.Set("Origin", "https://"+name)
			req.Header.Set("Referer", "https://"+name+"/form")
			res, err := c.Do(req)
			if err != nil {
				return nil, "", err
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			return res, string(b), err
		}
		set("old.test")
		r.to = "example.com"
		for range 2 { // the second time it is known
			res, body, err := ask("old.test")
			if err != nil || body != "hello from example.com" {
				t.Fatalf("%v: %q %v %+v", protos, body, err, r.Status())
			}
			if got.TLS.ServerName != "example.com" || got.Header.Get("Origin") != "https://example.com" || got.Header.Get("Referer") != "https://example.com/form" || got.URL.RequestURI() != "/x?y=1" {
				t.Errorf("%v: asked %q %v", protos, got.TLS.ServerName, got.Header)
			}
			if l := res.Header.Get("Location"); l != "https://old.test/in?next=https://example.com/" {
				t.Errorf("%v: location %q", protos, l)
			}
			if s := res.Header["Set-Cookie"]; !slices.Equal(s, []string{"a=1; Path=/; Secure", "b=2; Path=/"}) {
				t.Errorf("%v: cookies %q", protos, s)
			}
			if res.Header.Get("Strict-Transport-Security")+res.Header.Get("Alt-Svc") != "" {
				t.Errorf("%v: %v", protos, res.Header)
			}
			c.CloseIdleConnections()
		}
		// A site that can prove the old name is asked for that.
		set("example.com")
		r.to = "other.test"
		if res, body, err := ask("example.com"); err != nil || body != "hello from example.com" || !strings.HasPrefix(res.Header.Get("Location"), "https://example.com/in") {
			t.Errorf("%v: %q %v", protos, body, err)
		}
		// Where it is neither, the app gets what the site shows: no trust in it.
		set("old.test")
		n := r.Status().Intercepted
		if _, _, err := ask("old.test"); err == nil || r.Status().Intercepted != n || r.Status().SiteErr == 0 {
			t.Errorf("%v: a site that is neither: %v %+v", protos, err, r.Status())
		}
		// New settings: tried again. The address counts as well.
		set("old.test")
		r.to = "127.0.0.1"
		if _, body, err := ask("old.test"); err != nil || body != "hello from 127.0.0.1" {
			t.Errorf("%v: by address: %q %v", protos, body, err)
		}
		// No site is opened whose name has to stay hidden and cannot.
		r.Configure(config.MITM{On: true, ECHOnly: true}, lists(map[int][]string{1: {"*"}}))
		c.CloseIdleConnections()
		if _, _, err := ask("old.test"); err == nil || r.Status().NoECH == 0 {
			t.Errorf("%v: no ECH: %v", protos, err)
		}
	}
}

// The site sends its visitors on to its other name, with www. or without: the
// app stays with the name it asked for, and gets that one on a new connection.
func TestLedStays(t *testing.T) {
	for _, protos := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
		r, c := rulesRig(t, protos, everywhere{}, func(w http.ResponseWriter, req *http.Request) {
			if req.Host != "example.com" {
				w.Header().Set("Cache-Control", "max-age=99")
				w.Header().Set("Location", "https://example.com"+req.URL.RequestURI())
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
			io.WriteString(w, req.Host+req.URL.RequestURI())
		})
		if err := r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {"old.test"}})); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		to, moves, may := "www.example.com", 0, true
		r.to = to
		r.more = func(q *Request) {
			mu.Lock()
			defer mu.Unlock()
			q.To = to
			q.Moved = func(other string) bool {
				mu.Lock()
				defer mu.Unlock()
				if moves++; may {
					to = other
				}
				return may
			}
		}
		stays := http.ErrUseLastResponse
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return stays }
		res, err := c.Get("https://old.test/x?y=1")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://old.test/x?y=1" || res.Header.Get("Cache-Control") != "no-store" || moves != 1 {
			t.Errorf("%v: %d %v, %d moves", protos, res.StatusCode, res.Header, moves)
		}
		stays = nil
		c.CloseIdleConnections()
		mu.Lock()
		to = "www.example.com"
		mu.Unlock()
		if res, err = c.Get("https://old.test/x?y=1"); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "example.com/x?y=1" || res.Request.URL.Host != "old.test" {
			t.Errorf("%v: %q at %s", protos, b, res.Request.URL)
		}
		// Not twice: then it goes where the site sends it.
		stays, may, to = http.ErrUseLastResponse, false, "www.example.com"
		c.CloseIdleConnections()
		if res, err = c.Get("https://old.test/"); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMovedPermanently || res.Header.Get("Location") != "https://example.com/" {
			t.Errorf("%v: %d %v", protos, res.StatusCode, res.Header)
		}
	}
}

// A server may say nothing at all to a name it does not know.
func TestLedSilentSite(t *testing.T) {
	was := firstTimeout
	firstTimeout = 100 * time.Millisecond
	defer func() { firstTimeout = was }()
	s := newSite(t, func(c *tls.Config) {
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName != secretName {
				<-h.Context().Done()
				return nil, h.Context().Err()
			}
			time.Sleep(2 * firstTimeout) // slow, not silent
			return nil, nil
		}
	})
	r := newRig(t, s, everywhere{})
	r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {"old.test"}}))
	r.to = secretName
	for i := range 3 { // the second time it is known
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "old.test", RootCAs: r.trusted()})
		if err != nil {
			t.Fatalf("%d: %v %+v", i, err, r.Status())
		}
		c.Close()
	}
}

// Nothing goes on to where a rule leads once the policy's list is not in use,
// not even in a WebSocket.
func TestLedEnds(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, everywhere{}, func(w http.ResponseWriter, _ *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		io.Copy(c, b)
	})
	set := func(own map[int][]string) {
		if err := r.Configure(config.MITM{On: true}, lists(own)); err != nil {
			t.Fatal(err)
		}
	}
	set(map[int][]string{1: {"old.test"}})
	r.to = "example.com"
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "old.test", RootCAs: r.trusted(), NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: old.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	b := bufio.NewReader(c)
	if res, err := http.ReadResponse(b, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", res, err)
	}
	echo := func() error {
		io.WriteString(c, "ping")
		_, err := io.ReadFull(b, make([]byte, 4))
		return err
	}
	set(map[int][]string{1: {"old.test", "new.test"}})
	if err := echo(); err != nil {
		t.Fatalf("still agreed to: %v", err)
	}
	set(nil)
	if err := echo(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("goes on: %v", err)
	}
}

// One whose app does not say what it speaks is relayed as bytes, and ends too.
func TestLedBytesEnd(t *testing.T) {
	r, _ := rulesRig(t, []string{"http/1.1"}, everywhere{}, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	r.to = "example.com"
	set := func(own map[int][]string) {
		if err := r.Configure(config.MITM{On: true}, lists(own)); err != nil {
			t.Fatal(err)
		}
	}
	set(map[int][]string{1: {"old.test", "record:old.test"}})
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "old.test", RootCAs: r.trusted()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := bufio.NewReader(c)
	ask := func() error {
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		res, err := http.ReadResponse(b, nil)
		if err == nil {
			_, err = io.Copy(io.Discard, res.Body)
		}
		return err
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	set(nil)
	if err := ask(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("goes on: %v", err)
	}
}

// A request that waited goes on a new connection, which is asked for the
// name that the site has.
func TestLedHeld(t *testing.T) {
	for _, protos := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
		r, c := rulesRig(t, protos, everywhere{}, func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, "hello from "+req.Host) })
		if err := r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {"old.test"}})); err != nil {
			t.Fatal(err)
		}
		r.to = "example.com"
		r.Hub.SetContent(true)
		r.Hub.After(0)
		if err := r.Hub.Hold([]string{"old.test"}, ""); err != nil {
			t.Fatal(err)
		}
		go func() {
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
				for _, ev := range r.Hub.After(0).Events {
					if ev.Held == "waiting" {
						r.Hub.LetGo(ev.ID, inspect.Answer{})
						return
					}
				}
			}
		}()
		res, err := c.Get("https://old.test/")
		if err != nil {
			t.Fatal(protos, err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "hello from example.com" {
			t.Errorf("%v: %q", protos, b)
		}
	}
}

// A connection that is opened again for a request that waited hides the name
// as the first one did, also once the app's own answers are whole again.
func TestReopenedStaysHidden(t *testing.T) {
	k := echKey(t, 1, publicName)
	r := newRig(t, newSite(t, nil, k), everywhere{ECHAsSent: true})
	r.ech.Put(secretName, configList(k), time.Hour, time.Now())
	dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", r.s.ln.Addr().String()) }
	for _, hide := range []bool{true, false} {
		c, err := r.site(r.app, secretName, []string{"h2"}, nil, dial, hide).Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if c.ConnectionState().ECHAccepted != hide {
			t.Errorf("hidden: %v", !hide)
		}
		c.Close()
	}
}

// lists are policies that only have lines.
func lists(of map[int][]string) map[int]config.Intercept {
	out := map[int]config.Intercept{}
	for id, l := range of {
		out[id] = config.Intercept{Lines: l}
	}
	return out
}
