package intercept

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
			h.Set("Cache-Control", "public, max-age=2592000")
			h.Set("Expires", "Fri, 01 Jan 2038 00:00:00 GMT")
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
			req.Header.Set("If-None-Match", `"1"`)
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
			if got.Header.Get("If-None-Match") == "" {
				t.Errorf("%v: a guard against overwriting is gone", protos)
			}
			// Kept, a redirect outlives the rule.
			if k := res.Header.Get("Cache-Control"); k != "no-store" || res.Header.Get("Expires") != "" {
				t.Errorf("%v: may be kept: %q", protos, k)
			}
			if res.Header.Get("Strict-Transport-Security")+res.Header.Get("Alt-Svc") != "" {
				t.Errorf("%v: %v", protos, res.Header)
			}
			c.CloseIdleConnections()
		}
		req, _ := http.NewRequest("GET", "https://old.test/", nil)
		req.Header.Set("If-None-Match", `"1"`)
		req.Header.Set("If-Modified-Since", "Fri, 25 Dec 2026 00:00:00 GMT")
		if res, err := c.Do(req); err != nil {
			t.Error(err)
		} else if res.Body.Close(); got.Header.Get("If-None-Match")+got.Header.Get("If-Modified-Since") != "" {
			t.Errorf("%v: asked about a copy of the old site: %v", protos, got.Header)
		}
		c.CloseIdleConnections()
		// Servers that have both sites are asked for the one that the rule
		// leads to.
		set("www.example.com")
		for range 2 {
			if _, body, err := ask("www.example.com"); err != nil || body != "hello from example.com" {
				t.Errorf("%v: both: %q %v", protos, body, err)
			}
			c.CloseIdleConnections()
		}
		// With an address it is asked for its own name.
		r.to = "127.0.0.1"
		if _, body, err := ask("www.example.com"); err != nil || body != "hello from www.example.com" {
			t.Errorf("%v: both, by address: %q %v", protos, body, err)
		}
		// A site that can only prove the old name is asked for that.
		set("example.com")
		r.to = "other.test"
		if res, body, err := ask("example.com"); err != nil || body != "hello from example.com" || !strings.HasPrefix(res.Header.Get("Location"), "https://example.com/in") || res.Header.Get("Cache-Control") == "no-store" {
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
		r.Configure(config.MITM{On: true, ECHOnly: true}, lists(map[int][]string{1: {"**"}}))
		c.CloseIdleConnections()
		if _, _, err := ask("old.test"); err == nil || r.Status().NoECH == 0 {
			t.Errorf("%v: no ECH: %v", protos, err)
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
			if h.ServerName != "" {
				<-h.Context().Done()
				return nil, h.Context().Err()
			}
			time.Sleep(2 * firstTimeout) // slow, not silent
			return nil, nil
		}
	})
	r := newRig(t, s, everywhere{})
	r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {"old.test"}}))
	r.to = "127.0.0.1"
	for i := range 3 { // the second time it is known
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "old.test", RootCAs: r.trusted()})
		if err != nil {
			t.Fatalf("%d: %v %+v", i, err, r.Status())
		}
		c.Close()
	}
}

// Where the site that a rule leads to does not answer, the app does not get the
// one that it leads away from, which the same servers have.
func TestLedNotAway(t *testing.T) {
	s := newSite(t, func(c *tls.Config) {
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName != secretName {
				return nil, errors.New("not here")
			}
			return nil, nil
		}
	})
	r := newRig(t, s, everywhere{})
	r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {secretName}}))
	r.to = publicName
	for range 2 {
		if c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, InsecureSkipVerify: true}); err == nil {
			c.Close()
			t.Fatal("got the old site")
		}
	}
	if len(s.seen) != 0 {
		t.Error("the old site was asked")
	}
	// Nor where its certificate is for the right name, but not to be trusted,
	// or it cannot hide the name that has to be.
	s = newSite(t, nil)
	s.roots = x509.NewCertPool()
	for _, echOnly := range []bool{false, true} {
		r = newRig(t, s, everywhere{})
		r.Configure(config.MITM{On: true, ECHOnly: echOnly}, lists(map[int][]string{1: {secretName}}))
		r.to = publicName
		if c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, InsecureSkipVerify: true}); err == nil {
			c.Close()
			t.Errorf("ECH only %v: got the old site", echOnly)
		}
	}
}

// The same where all interception is at its limit, with a fake: line when the
// name cannot be hidden, and where the site's keys for hiding it are old: the
// certificate is then for the name in clear, and tells nothing of the site.
func TestLedNotAwayRarely(t *testing.T) {
	for _, way := range []string{"limit", "fake", "old keys"} {
		s := newSite(t, func(c *tls.Config) {
			ca, err := CreateCA(filepath.Join(t.TempDir(), "ca.pem"), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			other, _ := ca.Leaf("other.test")
			own := c.Certificates[0]
			c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if h.ServerName == "front.test" {
					return other, nil
				}
				return &own, nil
			}
			c.Certificates = nil
		})
		r := newRig(t, s, everywhere{})
		lines, conf := []string{secretName}, config.MITM{On: true}
		switch way {
		case "limit":
			r.Limit(1)
			r.active.Add(1)
		case "fake":
			lines, conf.ECHOnly = append(lines, "fake:"+secretName+"/x;body:y"), true
		case "old keys":
			r.ech.Put(publicName, configList(echKey(t, 1, "front.test")), time.Hour, time.Now())
		}
		r.Configure(conf, lists(map[int][]string{1: lines}))
		r.to = publicName
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err == nil {
			if n := c.ConnectionState().PeerCertificates[0].Issuer.CommonName; way != "fake" || !strings.HasPrefix(n, "Snake CA") {
				t.Errorf("%s: a certificate of %s", way, n)
			}
			c.Close()
		}
		s.mu.Lock()
		for _, st := range s.seen {
			if st.ServerName == secretName {
				t.Errorf("%s: the old site was asked", way)
			}
		}
		s.mu.Unlock()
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
