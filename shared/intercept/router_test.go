package intercept

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/intercept/inspect"
)

// What the router needs beside what a device does.

// An authority that the program keeps in its own way.
func TestOwnAuthority(t *testing.T) {
	made := 0
	dir := t.TempDir()
	m := &Proxy{
		Load: func() (*CA, error) { return nil, os.ErrNotExist },
		Create: func(now time.Time) (*CA, error) {
			made++
			return CreateCA(filepath.Join(dir, "own.pem"), now)
		},
	}
	on := config.MITM{On: true, Domains: []string{"*"}}
	if err := m.Configure(config.MITM{}, nil); err != nil || made != 0 {
		t.Fatalf("made %d while off: %v", made, err)
	}
	if err := m.Configure(on, nil); err != nil || made != 1 || !m.On(0) {
		t.Fatalf("made %d: %v", made, err)
	}
	if _, err := m.NewCA(); err != nil || made != 2 {
		t.Fatalf("made %d: %v", made, err)
	}

	// One that cannot be read is never replaced.
	bad := errors.New("damaged")
	m = &Proxy{Load: func() (*CA, error) { return nil, bad }, Create: m.Create}
	if err := m.Configure(on, nil); !errors.Is(err, bad) || made != 2 || m.On(0) || m.Status().Problem != "damaged" {
		t.Fatalf("made %d: %v", made, err)
	}

	// One from elsewhere: another one means that all are asked again.
	first, err := LoadCA(filepath.Join(dir, "own.pem"))
	if err != nil {
		t.Fatal(err)
	}
	m.SetCA(first)
	if err := m.Configure(on, nil); err != nil || !m.On(0) || m.Status().Problem != "" {
		t.Fatalf("%v, %+v", err, m.Status())
	}
	phone := config.App{Device: "192.168.1.5"}
	m.letPass(keyOf(phone, secretName), pass{app: phone}, time.Hour)
	m.SetCA(first)
	if m.Wants(phone, 0, secretName) {
		t.Fatal("the same authority: forgotten")
	}
	second, err := CreateCA(filepath.Join(dir, "own.pem"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.SetCA(second); !m.Wants(phone, 0, secretName) {
		t.Fatal("another authority: still left alone")
	}
}

// A device is many programs: what one of them says about the authority holds
// for the site only, unless the program can be told.
func TestDeviceIsNoProgram(t *testing.T) {
	r := newRig(t, newSite(t, nil), config.MITM{})
	r.app = config.App{Device: "192.168.1.5"}
	r.refuseCA(t, secretName)
	s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 })
	if s.List[0].Name != secretName || s.List[0].Reason != ReasonUnknown || s.Denied != 1 {
		t.Fatalf("%+v", s)
	}
	if !strings.HasPrefix(s.LastError, secretName+": 192.168.1.5 did not accept") {
		t.Fatalf("%q", s.LastError)
	}

	// Its Firefox is one, and has refused nothing yet.
	r.app.ID = "firefox"
	if !r.Wants(r.app, 0, secretName) {
		t.Fatal("another program of the device is left alone too")
	}
	r.refuseCA(t, secretName)
	r.wait(t, "listed", func(s Status) bool { return len(s.List) == 2 && s.List[0].Name == everySite })
}

// Who looks at a connection before Intercept can ask what holds for it.
func TestBlocks(t *testing.T) {
	r := newRig(t, newSite(t, nil), config.MITM{BlockRefused: true})
	if r.Blocks(browser, secretName) {
		t.Fatal("nothing was refused yet")
	}
	r.refuseCA(t, secretName)
	r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 })
	if !r.Blocks(browser, secretName) || r.Blocks(browser, "other.example") {
		t.Fatal("not the site it refused")
	}
	if r.NoECH("unknown.example") {
		t.Fatal("not known yet")
	}
	r.ech.Put("a.example", nil, time.Hour, time.Now())
	r.ech.Put("b.example", []byte{1}, time.Hour, time.Now())
	if !r.NoECH("a.example") || r.NoECH("b.example") {
		t.Fatal("which sites have no configuration")
	}
	r.NoteQUICDrop()
	if s := r.Status(); s.QUICDropped != 1 {
		t.Fatalf("%+v", s)
	}
}

// Where an App is a whole device, a site that fails for one of its programs is
// not opened unread to the others, if refusing programs are to be blocked.
func TestSiteFailsForOneProgram(t *testing.T) {
	for _, cert := range []bool{false, true} { // the site wants one from that program
		for _, many := range []bool{false, true} {
			for _, block := range []bool{false, true} {
				s := newSite(t, func(c *tls.Config) {
					if !cert {
						return
					}
					asks := c.Clone()
					asks.NextProtos, asks.ClientAuth = []string{"odd"}, tls.RequestClientCert
					c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
						if slices.Contains(h.SupportedProtos, "odd") {
							return asks, nil
						}
						return nil, nil
					}
				})
				r := newRig(t, s, config.MITM{BlockRefused: block})
				r.ManyPrograms = many
				for range 2 { // the second time it is not tried again
					c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: s.roots, NextProtos: []string{"odd"}})
					if err == nil {
						c.Close()
					}
					if (err == nil) != cert {
						t.Fatalf("certificate %v: %v", cert, err)
					}
				}
				if st := r.Status(); len(st.List) != 1 || !cert && st.SiteErr != 1 || st.Passed != 1 {
					t.Fatalf("certificate %v, many %v, block %v: %+v", cert, many, block, st)
				}
				if read := many && block; read {
					if !r.DropsQUIC(context.Background(), r.app, 0, secretName, nil) {
						t.Fatal("QUIC is a way around")
					}
					r.want(t, r.trusted(), true)
				} else {
					r.want(t, s.roots, false)
				}
			}
		}
	}
}

// Neither do programs that take turns make the site be tried each time, nor
// does one that takes the name to an address of its own open the site.
func TestSiteFailsByWay(t *testing.T) {
	r := newRig(t, newSite(t, nil), config.MITM{BlockRefused: true})
	r.ManyPrograms = true
	var to atomic.Pointer[site] // where the app goes instead
	r.more = func(q *Request) {
		if s := to.Load(); s != nil {
			q.Up.Close()
			q.Redial = func(context.Context) (net.Conn, error) { return net.Dial("tcp", s.ln.Addr().String()) }
			q.Up, _ = q.Redial(context.Background())
		}
	}
	dial := func(s *site, alpn ...string) error {
		to.Store(s)
		defer to.Store(nil)
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: s.roots, NextProtos: alpn})
		if err == nil {
			c.Close()
		}
		return err
	}
	other := newSite(t, nil) // its certificate is not one that Snake trusts
	for range 3 {
		for _, alpn := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}} {
			if err := dial(other, alpn...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s := r.Status(); s.SiteErr != 2 || s.Passed != 4 || len(s.List) != 1 || s.List[0].Blocked {
		t.Fatalf("%+v", s)
	}
	r.want(t, r.trusted(), true)
	r.refuseCA(t, secretName)
	r.wait(t, "listed once, as blocked", func(s Status) bool { return len(s.List) == 1 && s.List[0].Blocked })
	if err := dial(other, "http/1.1"); err == nil {
		t.Fatal("the site's trouble opens it to an app that is blocked")
	}
	r.Forget()
	if s := r.Status(); len(s.List) != 0 {
		t.Fatalf("%+v", s)
	}

	// The names of protocols may hold any byte.
	r.want(t, r.trusted(), true)
	if c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.s.roots, NextProtos: []string{"h2\x00http/1.1"}}); err == nil {
		c.Close()
		t.Fatal("the site speaks it")
	}
	r.want(t, r.trusted(), true)
	// Noted by a connection from before the setting was on.
	r.letPass(keyOf(r.app, secretName), pass{app: r.app, site: true}, time.Hour)
	r.want(t, r.trusted(), true)
	r.Forget()
	// An app that does not know the authority is not kept waiting for a site
	// that failed a moment ago.
	r.letPass(keyOf(r.app, secretName), pass{app: r.app, unknown: true}, time.Hour)
	before := r.Status().SiteErr
	for range 2 {
		if err := dial(other, "http/1.1"); err == nil {
			t.Fatal("reached the site")
		}
	}
	if s := r.Status(); s.SiteErr != before+1 {
		t.Fatalf("%+v", s)
	}
}

// What fake: lines answer needs no site: the certificate is offered again also
// a moment after the site failed.
func TestSiteFailsButFakes(t *testing.T) {
	s := newSite(t, nil)
	r := newRig(t, s, config.MITM{BlockRefused: true, SiteRules: []string{"fake:" + secretName + "/api;body:x"}})
	r.ManyPrograms, r.Roots = true, x509.NewCertPool() // it trusts no site
	r.letPass(keyOf(r.app, secretName), pass{app: r.app, unknown: true}, time.Hour)
	for i, roots := range []*x509.CertPool{s.roots, r.trusted()} { // told to trust it in between
		c, err := net.Dial("tcp", r.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		err = tls.Client(firefox{c}, &tls.Config{ServerName: secretName, RootCAs: roots, MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
		c.Close()
		if (err == nil) != (i == 1) {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	if s := r.Status(); s.SiteErr != 1 {
		t.Fatalf("tried again: %+v", s)
	}
}

func TestStaleECHIsCounted(t *testing.T) {
	now := echKey(t, 2, publicName)
	r := newRig(t, newSite(t, nil, now), config.MITM{})
	r.ech.Put(secretName, configList(echKey(t, 1, publicName)), time.Hour, time.Now())
	r.want(t, r.trusted(), true)
	if s := r.Status(); s.ECHRetried != 1 || s.Hidden != 1 {
		t.Fatalf("%+v", s)
	}
}

// The rules, texts and names a connection comes with.
func TestOfTheConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "100 EUR")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	r := newRig(t, &site{ln: srv.Listener, roots: roots}, config.MITM{Domains: []string{"*"}, Rules: []config.ContentRule{
		{Direction: "upload", Where: "url", Pattern: "/list", Action: "block"}}})
	r.app = config.App{Device: "192.168.1.5"}
	r.Blocked = "Blocked by the router.\n"
	var mu sync.Mutex
	var log []string
	trusted := 0
	r.Log = func(s string) { mu.Lock(); log = append(log, s); mu.Unlock() }
	r.Trusted = func(a config.App, ca *CA) {
		mu.Lock()
		defer mu.Unlock()
		if a.Device == "192.168.1.5" && ca == r.CA() {
			trusted++
		}
	}
	r.Hub.KeepAll = true
	r.more = func(q *Request) {
		q.Rules = inspect.Compile([]config.ContentRule{
			{Direction: "upload", Where: "url", Pattern: "/own", Action: "block"},
			{Direction: "download", Where: "body", Pattern: "EUR", Action: "replace", Replace: "USD"}}, nil)
		q.Exchange = func(o *inspect.Options) { o.App, o.Client, o.Policy = nil, "192.168.1.5", "Work" }
	}
	get := func(path string) string {
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: r.trusted()},
			DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", r.ln.Addr().String()) }}
		defer tr.CloseIdleConnections()
		res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	for path, want := range map[string]string{"/": "100 USD", "/own": r.Blocked, "/list": r.Blocked} {
		if got := get(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
	for _, e := range r.Hub.After(0).Events {
		if e.App != nil || e.Client != "192.168.1.5" || len(e.Matches) != 1 || e.Matches[0].Policy != "Work" {
			t.Errorf("%+v", e)
		}
	}
	r.refuseCA(t, "example.com")
	r.wait(t, "refused", func(s Status) bool { return s.Denied == 1 && s.LastError != "" })
	r.wait(t, "trusted", func(Status) bool { mu.Lock(); defer mu.Unlock(); return trusted == 3 })
	mu.Lock()
	defer mu.Unlock()
	if trusted != 3 || len(log) != 1 {
		t.Errorf("trusted %d times, log %q", trusted, log)
	}
}
