package intercept

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/sni"
)

// plainRig has connections of an app without TLS intercepted, whose site is h.
// Redirected ones are of policy 1. The client asks for any name.
func plainRig(t *testing.T, lines []string, to string, more func(*Request), h http.HandlerFunc) (*rig, *http.Client) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	r := newRig(t, newSite(t, nil), everywhere{})
	if err := r.Configure(config.MITM{On: true}, lists(map[int][]string{1: lines})); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", srv.Listener.Addr().String()) }
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, _, in := sni.HTTP(c, 5*time.Second)
				up, err := dial(context.Background())
				if err != nil {
					return
				}
				q := Request{App: browser, Policy: 1, Ended: r.Ended(), To: to, Name: req.Host, Client: in, Up: up, Redial: dial,
					Later: func(ctx context.Context) (net.Conn, Ask, error) { c, err := dial(ctx); return c, nil, err }}
				if more != nil {
					more(&q)
				}
				if r.WantsPlain(config.App{}, 1, req.Host) {
					if done, _ := r.InterceptPlain(q); done {
						return
					}
				}
				go io.Copy(up, in)
				io.Copy(c, up)
				up.Close()
			}()
		}
	}()
	tr := &http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return r, &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func fetch(t *testing.T, c *http.Client, url string, headers ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func TestPlainLed(t *testing.T) {
	r, c := plainRig(t, []string{"old.test"}, "new.test", nil, func(w http.ResponseWriter, req *http.Request) {
		if to := req.URL.Query().Get("to"); to != "" {
			w.Header().Set("Location", to)
			w.Header().Set("Set-Cookie", "a=1; Domain=new.test")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		fmt.Fprint(w, req.Host, " ", req.Header.Get("Referer"), " ", req.Header.Get("If-None-Match"))
	})
	if _, b := fetch(t, c, "http://old.test/", "Referer", "http://old.test/a", "If-None-Match", `"1"`); b != "new.test http://new.test/a " {
		t.Errorf("%q", b)
	}
	moved := func(to, want string) {
		t.Helper()
		res, _ := fetch(t, c, "http://old.test/?to="+to)
		if got := res.Header.Get("Location"); got != want || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Set-Cookie") != "a=1" {
			t.Errorf("%s: %q %v", to, got, res.Header)
		}
	}
	moved("http://new.test/x", "http://old.test/x")
	moved("https://new.test/x", "https://old.test/x")
	moved("http://other.test/x", "http://other.test/x")
	// An app that does not know the certificate could not open that one.
	r.letPass(keyOf(browser, "old.test"), pass{app: browser, reason: ReasonUnknown, unknown: true}, passFor)
	moved("https://new.test/x", "https://new.test/x")
	moved("http://new.test/x", "http://old.test/x")
	// Any other site is left alone.
	if _, b := fetch(t, c, "http://other.test/"); b != "other.test  " {
		t.Errorf("%q", b)
	}
	if s := r.Status(); s.Intercepted != 1 {
		t.Errorf("%+v", s)
	}
}

// At an address the server is asked for the name that the app wants.
func TestPlainLedToAddress(t *testing.T) {
	_, c := plainRig(t, []string{"old.test"}, "192.0.2.1", nil, func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, req.Host) })
	if _, b := fetch(t, c, "http://old.test/"); b != "old.test" {
		t.Errorf("%q", b)
	}
}

func TestPlainRules(t *testing.T) {
	r, c := plainRig(t, []string{"rewrite:a.test/v1;to:/v2", "replace:a.test/v2;text:hello;to:bye", "replace:a.test/v1;text:hello;to:bye",
		"drop:a.test/no", `fake[vars=true]:a.test/fake;body:"made up {url}"`}, "", nil,
		func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "hello "+req.Host+req.URL.Path)
			w.(http.Flusher).Flush()
		})
	r.Hub.SetContent(true)
	r.Hub.After(0)
	for path, want := range map[string]string{"/v1/x": "bye a.test/v2/x", "/y": "hello a.test/y", "/fake": "made up http://a.test/fake", "/no": r.Blocked + blockedText} {
		if _, b := fetch(t, c, "http://a.test"+path); b != want {
			t.Errorf("%s: %q", path, b)
		}
	}
	for _, ev := range r.Hub.After(0).Events {
		if ev.Scheme != "http" {
			t.Errorf("%+v", ev)
		}
		if ev.Path != "/y" {
			continue
		}
		d, err := r.Hub.Draft(ev.ID)
		if err != nil || d.URL != "http://a.test/y" {
			t.Errorf("%q %v", d.URL, err)
		}
	}
}

func TestPlainElsewhere(t *testing.T) {
	s, _ := rulesRig(t, []string{"http/1.1"}, everywhere{}, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Location", "/v2/next")
		fmt.Fprint(w, req.Host, req.URL.Path, req.Header.Get("Cookie"), req.TLS != nil)
	})
	way := &otherWay{addr: s.s.ln.Addr().String()}
	r, c := plainRig(t, []string{"rewrite:a.test/v1;to:www.example.com/v2"}, "", func(q *Request) { q.Elsewhere = way },
		func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, "itself") })
	r.Roots = s.Roots
	res, b := fetch(t, c, "http://a.test/v1/x", "Cookie", "id=1")
	if b != "www.example.com/v2/xtrue" || res.Header.Get("Location") != "http://a.test/v1/next" {
		t.Errorf("%q %v", b, res.Header)
	}
	if _, b := fetch(t, c, "http://a.test/"); b != "itself" {
		t.Errorf("%q", b)
	}
}

// A program that takes the server for a proxy asks for several sites on one
// connection.
func TestPlainStrangers(t *testing.T) {
	const no = "421 This connection is for another site.\n"
	for _, v := range [][3]string{{"", "other.test", "200 other.test "}, {"", "B.test.", no}, {"new.test", "other.test", no}} {
		to, other, want := v[0], v[1], v[2]
		_, c := plainRig(t, []string{"drop:a.test/no", "drop:b.test", `header:a.test;set:"X-A: 1"`}, to, nil, func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, req.Host, " ", req.Header.Get("X-A")) })
		conn, err := c.Transport.(*http.Transport).DialContext(context.Background(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		in := bufio.NewReader(conn)
		got := ""
		for _, host := range []string{"a.test:80", other} {
			fmt.Fprintf(conn, "GET /no HTTP/1.1\r\nHost: %s\r\n\r\n", host)
			res, err := http.ReadResponse(in, nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			got = fmt.Sprint(res.StatusCode, " ", string(b))
			if host == "a.test:80" && res.StatusCode != http.StatusForbidden {
				t.Errorf("%q: %s", to, got)
			}
		}
		if got != want {
			t.Errorf("%q: %q", to, got)
		}
	}
}

// An answer that ends with its connection is whole, and new rules end a
// connection that is relayed as bytes.
func TestPlainEnds(t *testing.T) {
	r, c := plainRig(t, []string{"a.test"}, "", nil, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/end" {
			io.WriteString(w, "on")
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nall of it")
		conn.Close()
	})
	if _, b := fetch(t, c, "http://a.test/"); b != "on" {
		t.Fatalf("%q", b)
	}
	r.Configure(config.MITM{On: true}, lists(map[int][]string{1: {"replace:a.test;text:all;to:some"}}))
	r.wait(t, "ended", func(s Status) bool { return s.Active == 0 })
	if _, b := fetch(t, c, "http://a.test/end"); b != "some of it" {
		t.Errorf("%q", b)
	}
}

func TestPlainSentAgain(t *testing.T) {
	r, c := plainRig(t, []string{"old.test"}, "new.test", nil, func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, req.Host, req.URL.Path) })
	r.Hub.SetContent(true)
	r.Hub.After(0)
	fetch(t, c, "http://old.test/x")
	d, err := r.Hub.Draft(r.Hub.After(0).Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.Send(d, plainWay{c.Transport.(*http.Transport)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if e, _ := r.Hub.Event(id); e.Done {
			if e.RespBody != "new.test/x" || e.Scheme != "http" {
				t.Errorf("%+v", e)
			}
			break
		} else if time.Now().After(end) {
			t.Fatalf("%+v", e)
		}
	}
}

type plainWay struct{ tr *http.Transport }

func (w plainWay) Dial(ctx context.Context, _ config.App, name string, port uint16) (net.Conn, Led, error) {
	if port != 80 {
		return nil, Led{}, fmt.Errorf("port %d", port)
	}
	c, err := w.tr.DialContext(ctx, "", "")
	return c, Led{Policy: 1, To: "new.test"}, err
}
func (plainWay) Asker(config.App, string) Ask { return nil }
