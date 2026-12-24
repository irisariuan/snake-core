package mitm

import (
	"crypto/tls"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
)

// A redirect: rule leads old.test to a site that is only example.com.
func TestLedSite(t *testing.T) {
	for _, protos := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
		var got http.Request
		r, c := rulesRig(t, protos, config.MITM{}, func(w http.ResponseWriter, req *http.Request) {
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
			if err := r.Configure(config.MITM{On: true}, map[int][]string{1: {line}}); err != nil {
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
		// The list for all connections says nothing about it.
		r.Configure(config.MITM{On: true, Domains: []string{"*"}}, nil)
		c.CloseIdleConnections()
		r.to = "example.com"
		if _, _, err := ask("old.test"); err == nil {
			t.Errorf("%v: led without the policy's own list", protos)
		}
		// Nor is a site opened whose name has to stay hidden and cannot.
		r.Configure(config.MITM{On: true, ECHOnly: true}, map[int][]string{1: {"*"}})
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
			if h.ServerName != secretName {
				<-h.Context().Done()
				return nil, h.Context().Err()
			}
			return nil, nil
		}
	})
	r := newRig(t, s, config.MITM{})
	r.Configure(config.MITM{On: true}, map[int][]string{1: {"old.test"}})
	r.to = secretName
	c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: "old.test", RootCAs: r.trusted()})
	if err != nil {
		t.Fatalf("%v %+v", err, r.Status())
	}
	c.Close()
}
