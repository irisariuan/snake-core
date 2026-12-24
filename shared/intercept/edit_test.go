package intercept

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/intercept/inspect"
)

// The lines of shared/sitelist/edit.go on real connections.
func TestEditLines(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, agent := r.Header["User-Agent"]
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"1"`)
			_, _ = io.WriteString(w, `{"user":{"name":"Al","id":1},"ads":[1,2],"got":"`+strings.ReplaceAll(string(b), `"`, "'")+`"}`)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "site's 404")
		case "/agent":
			if agent {
				_, _ = io.WriteString(w, "agent "+r.Header.Get("User-Agent"))
			}
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("x", 6000))
		default:
			w.Header().Set("X-Old", "1")
			_, _ = io.WriteString(w, r.Method+" "+r.Header.Get("X-New")+" "+strings.Join(r.Header.Values("Cookie"), ";")+" "+string(b))
		}
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		hub.After(0)
		c := relayFixture(t, proto, nil, hub, site,
			"append:site.test/page;body:<end>",
			"append[in=upload]:site.test/page;body:&more=1",
			`header:site.test/page;set:"X-New: yes"`,
			"header:site.test;delete:Cookie",
			"header:site.test/agent;delete:User-Agent",
			"header[in=download]:site.test/page;delete:X-Old",
			"header[in=download]:site.test/page;add:Access-Control-Allow-Origin\\:\\ *",
			"replace:site.test/json;field:user.name;to:Bob",
			"remove:site.test/json;field:ads",
			"append:site.test/json;field:user.vip;value:true",
			"replace[in=upload;method=PUT]:site.test/json;field:a;to:2",
			"drop[method=DELETE]:site.test",
			"drop[status=404]:site.test",
			"slow[delay=100ms]:site.test/wait",
			"slow[speed=20KB]:site.test/big",
		)
		do := func(method, path, kind, text string) (*http.Response, string) {
			t.Helper()
			req, err := http.NewRequest(method, "https://site.test"+path, strings.NewReader(text))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", kind)
			req.Header.Set("Cookie", "secret=1")
			resp, err := c.Do(req)
			if err != nil {
				t.Errorf("%s %s %s: %v", proto, method, path, err)
				return &http.Response{Header: http.Header{}}, ""
			}
			defer func() { _ = resp.Body.Close() }()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Errorf("%s %s %s: %v", proto, method, path, err)
			}
			return resp, string(b)
		}
		r, got := do("POST", "/page", "application/x-www-form-urlencoded", "a=1")
		if got != "POST yes  a=1&more=1<end>" || r.Header.Get("X-Old") != "" || r.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: %q %v", proto, got, r.Header)
		}
		if _, got = do("GET", "/agent", "text/plain", ""); got != "" {
			t.Errorf("%s: %q", proto, got)
		}
		if r, got = do("PUT", "/json", "application/json", `{"a": 1}`); got != `{"user":{"name":"Bob","id":1,"vip":true},"got":"{'a': 2}"}` || r.Header.Get("ETag") != "" {
			t.Errorf("%s: %s %v", proto, got, r.Header)
		}
		if _, got = do("POST", "/json", "application/json", `{"a": 1}`); !strings.Contains(got, `"{'a': 1}"`) {
			t.Errorf("%s: %s", proto, got)
		}
		for _, x := range [][2]string{{"DELETE", "/x"}, {"GET", "/missing"}} {
			if r, got = do(x[0], x[1], "text/plain", ""); r.StatusCode != http.StatusForbidden || !strings.HasPrefix(got, "Blocked") {
				t.Errorf("%s %s: %d %s", proto, x, r.StatusCode, got)
			}
		}
		start := time.Now()
		if do("GET", "/wait", "text/plain", ""); time.Since(start) < 100*time.Millisecond {
			t.Errorf("%s: not delayed", proto)
		}
		start = time.Now()
		if _, got = do("GET", "/big", "text/plain", ""); len(got) != 6000 || time.Since(start) < 280*time.Millisecond {
			t.Errorf("%s: %d bytes in %v", proto, len(got), time.Since(start))
		}
		// An app that gives up does not leave the wait behind.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://site.test/wait", nil)
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s: it was answered", proto)
		}
		cancel()
		if n := hub.Counters(); n.Blocked != 2 || n.Replaced < 10 || n.Recorded != 0 {
			t.Errorf("%s: %+v", proto, n)
		}
	}
}

// A request that breaks off does not take along what a rule takes out, and
// one whose app has gone while it waits is not sent.
func TestEditBroken(t *testing.T) {
	var got atomic.Pointer[string]
	var reached atomic.Int32
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s := string(b)
		if r.URL.Path == "/wait" {
			reached.Add(1)
			return
		}
		got.Store(&s)
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		c := relayFixture(t, proto, nil, nil, site, "remove[in=upload]:site.test/login;field:password", "slow[delay=300ms;method=POST]:site.test/wait")
		var zipped bytes.Buffer
		z := gzip.NewWriter(&zipped)
		_, _ = io.WriteString(z, `{"password":"hunter2","x":1}`)
		_ = z.Close()
		for _, body := range [][]byte{zipped.Bytes()[:zipped.Len()-4], zipped.Bytes()} {
			req, _ := http.NewRequest("POST", "https://site.test/login", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", "gzip")
			if resp, err := c.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			time.Sleep(20 * time.Millisecond)
			if s := got.Load(); s != nil && strings.Contains(*s, "hunter2") {
				t.Errorf("%s: the site got %q", proto, *s)
			}
		}
		if s := got.Load(); s == nil || *s != `{"x":1}` {
			t.Errorf("%s: %v", proto, s)
		}
		got.Store(nil)
		for i := range 6 {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			req, _ := http.NewRequestWithContext(ctx, "post", "https://site.test/wait", strings.NewReader("order=1"))
			if i%2 == 1 {
				req.ContentLength = -1 // in chunks
			}
			if resp, err := c.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			cancel()
		}
		time.Sleep(500 * time.Millisecond)
		if n := reached.Load(); n != 0 {
			t.Errorf("%s: the site got %d requests that were given up", proto, n)
		}
	}
}

// A line that blocks a body does so too when the request waited and another
// line answers it.
func TestEditFakeSlowBody(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		c := relayFixture(t, proto, nil, nil, http.NotFoundHandler(), "slow[delay=50ms]:site.test", "drop[in=upload]:site.test;text:secret", "fake:site.test;body:hi")
		r, w := io.Pipe()
		go func() {
			_, _ = io.WriteString(w, "begins")
			time.Sleep(200 * time.Millisecond)
			_, _ = io.WriteString(w, "secret")
			_ = w.Close()
		}()
		req, _ := http.NewRequest("POST", "https://site.test/", r)
		req.ContentLength = 12
		req.Header.Set("Content-Type", "text/plain")
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		if b, _ := io.ReadAll(resp.Body); string(b) == "hi" {
			t.Errorf("%s: it was answered", proto)
		}
		_ = resp.Body.Close()
	}
}
