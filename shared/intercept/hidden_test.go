package intercept

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/sni"
)

// hides is a rig whose app hides the site's name by itself.
type hides struct {
	*rig
	addr string
	mu   sync.Mutex
	sent bytes.Buffer // all that went to the site
	errs []error
	seen bool
	dst  string
}

// tap keeps what is written.
type tap struct {
	net.Conn
	h *hides
}

func (c tap) Write(b []byte) (int, error) {
	c.h.mu.Lock()
	c.h.sent.Write(b)
	c.h.mu.Unlock()
	return c.Conn.Write(b)
}

func newHides(t *testing.T, s *site, c config.MITM) *hides {
	t.Helper()
	c.OpenECH = true
	h := &hides{rig: newRig(t, s, c)}
	h.accepts(keyOf(h.app, "other.example"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	h.addr = ln.Addr().String()
	dial := func(context.Context) (net.Conn, error) {
		c, err := net.Dial("tcp", h.s.ln.Addr().String())
		return tap{c, h}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				hello, whole, in := sni.TCPHello(c)
				up, err := dial(nil)
				if err != nil || !whole {
					return
				}
				client, up, done, err := h.Hidden(Request{App: h.app, Name: hello.ServerName, ALPN: hello.ALPN, ECH: hello.ECH, Client: in, Up: up, Redial: dial, Seen: h.seen, Dst: h.dst})
				if err != nil {
					h.mu.Lock()
					h.errs = append(h.errs, err)
					h.mu.Unlock()
				}
				if done || err != nil {
					return
				}
				go func() { io.Copy(up, client); up.Close() }()
				io.Copy(client, up)
				client.Close()
			}()
		}
	}()
	return h
}

// visit is what a browser does with a site's keys: turned down, it tries once
// more with those that it was given. tries is how many hellos it took.
func (h *hides) visit(t *testing.T, list []byte, change func(*tls.Config)) (issuer string, tries int, err error) {
	t.Helper()
	roots := h.s.roots.Clone()
	roots.AddCert(h.CA().Cert)
	for tries = 1; ; tries++ {
		conf := &tls.Config{ServerName: secretName, RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}, EncryptedClientHelloConfigList: list}
		if change != nil {
			change(conf)
		}
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.addr, conf)
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && tries == 1 && len(rej.RetryConfigList) > 0 {
			list = rej.RetryConfigList
			continue
		}
		if err != nil {
			return "", tries, err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("hello"))
		b := make([]byte, 5)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "HELLO" {
			t.Fatalf("%q %v", b, err)
		}
		if !c.ConnectionState().ECHAccepted {
			t.Fatal("the app's ECH was not accepted")
		}
		return c.ConnectionState().PeerCertificates[0].Issuer.CommonName, tries, nil
	}
}

const theirs = "public web CA"

// wantHidden: the site took hidden hellos only, and nobody on the way saw
// the name.
func (h *hides) wantHidden(t *testing.T, issuer string, ours bool, err error) {
	t.Helper()
	if err != nil || (issuer != theirs) != ours {
		h.mu.Lock()
		defer h.mu.Unlock()
		t.Fatalf("issuer %q, %v; want Snake's %v (%v, %s)", issuer, err, ours, h.errs, h.Status().LastError)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if bytes.Contains(h.sent.Bytes(), []byte(secretName)) {
		t.Fatal("the name went out in clear")
	}
	for _, s := range h.s.states() {
		if !s.ECHAccepted && s.ServerName != publicName { // the probe says that one
			t.Fatal("a connection that is not hidden")
		}
	}
}

func TestHiddenByTheApp(t *testing.T) {
	unlisted := config.MITM{Domains: []string{"else.example"}}
	retry := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP521} } // the app sends no share for it
	for name, c := range map[string]struct {
		conf config.MITM
		site func(*tls.Config)
		app  func(*tls.Config)
		ours bool
	}{
		"listed":                {ours: true},
		"unlisted":              {conf: unlisted},
		"left out":              {conf: config.MITM{Domains: []string{"example", "!" + secretName}}},
		"HelloRetry":            {conf: unlisted, site: retry},
		"only X25519":           {conf: unlisted, app: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		"listed, HelloRetry":    {ours: true, site: retry},
		"listed, only hidden":   {conf: config.MITM{ECHOnly: true}, ours: true},
		"listed, no upgrade":    {conf: config.MITM{ECHAsSent: true}, ours: true},
		"unlisted, big hello":   {conf: unlisted, app: func(c *tls.Config) { c.NextProtos = append(c.NextProtos, string(bytes.Repeat([]byte("p"), 200))) }},
		"unlisted, client auth": {conf: unlisted, site: func(c *tls.Config) { c.ClientAuth = tls.RequestClientCert }},
	} {
		t.Run(name, func(t *testing.T) {
			k := echKey(t, 1, publicName)
			h := newHides(t, newSite(t, c.site, k), c.conf)
			for range 2 {
				issuer, tries, err := h.visit(t, configList(k), c.app)
				h.wantHidden(t, issuer, c.ours, err)
				if tries != 2 {
					t.Fatalf("%d hellos", tries)
				}
			}
		})
	}
}

// Whatever keeps a listed site from being intercepted, it opens, hidden.
func TestHiddenNotIntercepted(t *testing.T) {
	for name, broken := range map[string]func(*hides){
		"let through": func(h *hides) { h.letPass(keyOf(h.app, secretName), pass{app: h.app}, time.Hour) },
		"busy":        func(h *hides) { h.Limit(1); h.active.Add(1) },
	} {
		t.Run(name, func(t *testing.T) {
			k := echKey(t, 1, publicName)
			h := newHides(t, newSite(t, nil, k), config.MITM{})
			broken(h)
			issuer, _, err := h.visit(t, configList(k), nil)
			h.wantHidden(t, issuer, false, err)
		})
	}
	t.Run("client certificate", func(t *testing.T) {
		k := echKey(t, 1, publicName)
		h := newHides(t, newSite(t, func(c *tls.Config) { c.ClientAuth = tls.RequestClientCert }, k), config.MITM{})
		issuer, _, err := h.visit(t, configList(k), nil)
		h.wantHidden(t, issuer, false, err)
	})
}

// A site that changes its keys: those that Snake kept are turned down.
func TestHiddenNewKeys(t *testing.T) {
	for i := range 4 {
		ours := i&1 != 0
		old, now := echKey(t, 1, publicName), echKey(t, 2, publicName)
		keys := []tls.EncryptedClientHelloKey{old}
		var mu sync.Mutex
		s := newSite(t, func(c *tls.Config) {
			c.GetEncryptedClientHelloKeys = func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
				mu.Lock()
				defer mu.Unlock()
				return keys, nil
			}
			if i&2 != 0 {
				c.CurvePreferences = []tls.CurveID{tls.CurveP521}
			}
		})
		c := config.MITM{Domains: []string{secretName}} // not the outer name
		if !ours {
			c.Domains = []string{"else.example"}
		}
		h := newHides(t, s, c)
		issuer, _, err := h.visit(t, configList(old), nil)
		h.wantHidden(t, issuer, ours, err)
		mu.Lock()
		keys = []tls.EncryptedClientHelloKey{now}
		mu.Unlock()
		// The app has the old key still, as Snake does.
		issuer, _, err = h.visit(t, configList(old), nil)
		h.wantHidden(t, issuer, ours, err)
		// The app has a key that Snake knows nothing of: the site gives it the
		// new one, and with that it gets through, on all its connections.
		h.mu.Lock()
		h.fronts = nil
		h.mu.Unlock()
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				issuer, tries, err := h.visit(t, configList(old), nil)
				if issuer != theirs || err != nil || tries != 2 {
					t.Errorf("%q, %v after %d hellos", issuer, err, tries)
				}
			})
		}
		wg.Wait()
		h.wantHidden(t, theirs, false, nil)
		// Only those: the next one is Snake's again.
		issuer, _, err = h.visit(t, configList(now), nil)
		h.wantHidden(t, issuer, ours, err)
	}
}

// A site that begins to use ECH, or whose name stands for others, after Snake
// asked: an app that hides the name is not told that there is no ECH.
func TestHiddenListedOuterName(t *testing.T) {
	k := echKey(t, 1, secretName)
	for name, seen := range map[string]bool{"not seen": false, "seen": true} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var keys []tls.EncryptedClientHelloKey
			h := newHides(t, newSite(t, func(c *tls.Config) {
				c.GetEncryptedClientHelloKeys = func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
					mu.Lock()
					defer mu.Unlock()
					return keys, nil
				}
			}), config.MITM{})
			h.seen = seen
			if f := h.frontOf(Request{Redial: func(context.Context) (net.Conn, error) { return net.Dial("tcp", h.s.ln.Addr().String()) }}, secretName); f.err != nil || f.Front != nil {
				t.Fatalf("%+v", f)
			}
			mu.Lock()
			keys = []tls.EncryptedClientHelloKey{k}
			mu.Unlock()
			for _, list := range [][]byte{configList(k), configList(echKey(t, 7, secretName))} { // the site's, and one that it no longer has
				issuer, tries, err := h.visit(t, list, nil)
				if err != nil || issuer == theirs || tries != 2 {
					t.Fatalf("%q, %v after %d hellos (%v)", issuer, err, tries, h.errs)
				}
			}
			// With its name in clear it is intercepted too.
			if !h.Wants(h.app, 0, secretName) {
				t.Fatal("let through")
			}
		})
	}
}

// A server that is not the right one for a name changes nothing for the one
// that is.
func TestHiddenWrongServer(t *testing.T) {
	k := echKey(t, 1, publicName)
	h := newHides(t, newSite(t, nil, k), config.MITM{})
	evil := newSite(t, nil, k) // with a certificate that nobody trusts
	ask := func(dst string, s *site) carrier {
		return h.frontOf(Request{Dst: dst, Redial: func(context.Context) (net.Conn, error) { return net.Dial("tcp", s.ln.Addr().String()) }}, publicName)
	}
	if f := ask("evil", evil); f.err == nil {
		t.Fatal("believed")
	}
	if f := ask("right", h.s); f.err != nil || f.Front == nil {
		t.Fatalf("%v", f.err)
	}
	h.renew(publicName, ask("right", h.s))
	if f := ask("evil", evil); f.err != nil || f.Front == nil {
		t.Fatalf("%v", f.err)
	}
	h.dst = "right"
	issuer, _, err := h.visit(t, configList(k), nil)
	h.wantHidden(t, issuer, true, err)
}

// Only an app that accepted the certificate is answered under the outer name,
// and one that refuses it there is left alone from then on.
func TestHiddenOtherApps(t *testing.T) {
	k := echKey(t, 1, publicName)
	alone := func(t *testing.T, h *hides) {
		t.Helper()
		issuer, tries, err := h.visit(t, configList(k), nil)
		h.wantHidden(t, issuer, false, err)
		if tries != 1 {
			t.Fatal("it was answered")
		}
	}
	t.Run("never accepted", func(t *testing.T) {
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		h.Forget()
		alone(t, h)
	})
	t.Run("not known", func(t *testing.T) {
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		h.app = config.App{}
		h.accepts(keyOf(h.app, "other.example"))
		alone(t, h)
	})
	t.Run("switched off", func(t *testing.T) {
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		h.Configure(config.MITM{On: true, Domains: []string{"example"}}, nil)
		alone(t, h)
	})
	t.Run("refuses", func(t *testing.T) {
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		if _, _, err := h.visit(t, configList(k), func(c *tls.Config) { c.RootCAs = h.s.roots }); err == nil {
			t.Fatal("accepted")
		}
		h.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 && s.List[0].Name == publicName })
		alone(t, h)
	})
	t.Run("never comes back", func(t *testing.T) {
		h := newHides(t, newSite(t, nil, k), config.MITM{})
		now := time.Now()
		h.now = func() time.Time { return now }
		for range silentStrikes {
			if !h.mayOffer(h.app, keyOf(h.app, publicName)) {
				t.Fatal("too soon")
			}
		}
		now = now.Add(handshakeTimeout)
		if h.mayOffer(h.app, keyOf(h.app, publicName)) {
			t.Fatal("offered forever")
		}
		alone(t, h)
	})
}

// A name with a made-up extension is the site's own: such a site is
// intercepted like one whose lookup was seen, and nobody is asked about it.
func TestHiddenMadeUp(t *testing.T) {
	grease := configList(echKey(t, 9, secretName)) // the outer hello says the name itself
	for _, listed := range []bool{false, true} {
		for _, behind := range []bool{false, true} { // the site can also be hidden, behind another name
			s := newSite(t, nil)
			if behind {
				s = newSite(t, nil, echKey(t, 1, publicName))
			}
			c := config.MITM{}
			if !listed {
				c.Domains = []string{"else.example"}
			}
			h := newHides(t, s, c)
			roots := x509.NewCertPool()
			roots.AddCert(h.CA().Cert)
			if !listed {
				roots = h.s.roots
			}
			_, _, err := h.visit(t, grease, func(c *tls.Config) { c.RootCAs = roots })
			// Turned down by the site, or taken up with Snake's key.
			var rej *tls.ECHRejectionError
			if listed != (err == nil) || !listed && !behind && !errors.As(err, &rej) {
				t.Fatalf("listed %v, behind another name %v: %v", listed, behind, err)
			}
			if h.HiddenQUIC(h.app, 0, secretName) != listed || !h.HiddenQUIC(h.app, 0, "unknown.example") {
				t.Fatal("QUIC")
			}
		}
	}
}

// A site that hides its own name behind another: whether an extension is made
// up is found out without showing the name, also with an old key.
func TestAskedHidden(t *testing.T) {
	grease := configList(echKey(t, 9, secretName))
	k, old := echKey(t, 1, publicName), echKey(t, 2, publicName)
	for what, c := range map[string]struct {
		list []byte
		site tls.EncryptedClientHelloKey
		show bool
	}{
		"its key":       {list: configList(k), site: k},
		"an old key":    {list: configList(old), site: k},
		"none any more": {list: configList(k), show: true},
		"never had one": {show: true},
		"no use":        {list: []byte{0, 5, 0xfe, 0x0a, 0, 1, 0}, show: true},
	} {
		t.Run(what, func(t *testing.T) {
			var keys []tls.EncryptedClientHelloKey
			if c.site.Config != nil {
				keys = append(keys, c.site)
			}
			h := newHides(t, newSite(t, nil, keys...), config.MITM{})
			h.seen = true
			h.ech.Put(secretName, c.list, time.Hour, time.Now())
			// Intercepted, it has the extension turned down by Snake.
			_, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", h.addr, &tls.Config{ServerName: secretName, RootCAs: h.trusted(), EncryptedClientHelloConfigList: grease})
			var rej *tls.ECHRejectionError
			if !errors.As(err, &rej) {
				t.Fatal(err)
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if shown := bytes.Contains(h.sent.Bytes(), []byte(secretName)); shown != c.show {
				t.Errorf("the name went out in clear: %v", shown)
			}
		})
	}
}

// A name that others are hidden behind stays that, whatever its record says.
func TestAskedAgainOuterName(t *testing.T) {
	other := echKey(t, 2, secretName)
	h := newHides(t, newSite(t, nil, echKey(t, 1, publicName), other), config.MITM{})
	r := Request{Redial: func(context.Context) (net.Conn, error) { return net.Dial("tcp", h.s.ln.Addr().String()) }}
	f := h.frontOf(r, publicName)
	for range 2 {
		if f.err != nil || f.Front == nil {
			t.Fatalf("%+v", f)
		}
		h.ech.Put(publicName, configList(other), time.Hour, time.Now())
		h.renew(publicName, f)
		f = h.frontOf(r, publicName)
	}
}

// An app has a site's new key before Snake does.
func TestHiddenNewerKey(t *testing.T) {
	old, now := echKey(t, 1, publicName), echKey(t, 2, publicName)
	keys := []tls.EncryptedClientHelloKey{old}
	var mu sync.Mutex
	h := newHides(t, newSite(t, func(c *tls.Config) {
		c.GetEncryptedClientHelloKeys = func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
			mu.Lock()
			defer mu.Unlock()
			return keys, nil
		}
	}), config.MITM{Domains: []string{secretName}})
	issuer, _, err := h.visit(t, configList(old), nil)
	h.wantHidden(t, issuer, true, err)
	mu.Lock()
	keys = []tls.EncryptedClientHelloKey{now, old}
	mu.Unlock()
	h.mu.Lock() // the rig's: before the next connection
	later := time.Now().Add(2 * time.Minute)
	h.now = func() time.Time { return later }
	h.mu.Unlock()
	for range 2 {
		issuer, _, err = h.visit(t, configList(now), nil)
		h.wantHidden(t, issuer, true, err)
	}
}

func TestSecondTries(t *testing.T) {
	now := time.Now()
	m := &Proxy{now: func() time.Time { return now }}
	k := keyOf(browser, publicName)
	old := m.letNext(k)
	now = now.Add(time.Minute)
	if m.isLet(k) {
		t.Fatal("after its time")
	}
	m.letNext(k)
	old() // of one that is over
	back := m.letNext(k)
	back()
	if !m.isLet(k) || m.isLet(k) || len(m.let) != 0 {
		t.Fatal("not one for each")
	}
}

// What an app sends after its hello, cut anywhere: turned down, or going on.
func TestGoesOn(t *testing.T) {
	record := func(typ byte, n int) []byte {
		return append([]byte{typ, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...)
	}
	down := slices.Concat(record(22, 1700), record(20, 1), record(22, 1800), record(23, 53), record(23, 19))
	for name, c := range map[string]struct {
		sent []byte
		want bool
	}{
		"turned down": {down, false},
		"in one":      {slices.Concat(record(22, 1700), record(20, 1), record(23, 61), record(23, 19)), false},
		"goes on":     {slices.Concat(record(22, 1700), record(20, 1), record(23, 53), record(23, 120)), true},
	} {
		for size := 1; size < 9; size++ {
			a, b := net.Pipe()
			go func() { a.Write(c.sent); a.Close() }()
			on := false
			g := &goesOn{Conn: b, app: func() { on = true }}
			if n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{g}, make([]byte, size)); err != nil || int(n) != len(c.sent) || on != c.want {
				t.Fatalf("%s, %d at a time: %v, %d %v", name, size, on, n, err)
			}
		}
	}
}
