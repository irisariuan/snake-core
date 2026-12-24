package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/sni"
)

// hides is a rig whose app hides the site's name by itself.
type hides struct {
	*rig
	addr string
	mu   sync.Mutex
	sent bytes.Buffer // all that went to the site
	errs []error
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
				client, up, done, err := h.Hidden(Request{App: h.app, Name: hello.ServerName, ALPN: hello.ALPN, ECH: hello.ECH, Client: in, Up: up, Redial: dial})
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
	retry := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} }
	for name, c := range map[string]struct {
		conf config.MITM
		site func(*tls.Config)
		app  func(*tls.Config)
		ours bool
	}{
		"listed":                {ours: true},
		"unlisted":              {conf: unlisted},
		"left out":              {conf: config.MITM{Domains: []string{"example", "!" + secretName}}},
		"only P-384":            {conf: unlisted, site: retry},
		"only X25519":           {conf: unlisted, app: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		"listed, HelloRetry":    {ours: true, site: retry},
		"listed, only hidden":   {conf: config.MITM{ECHOnly: true}, ours: true},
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
		"busy":        func(h *hides) { h.MaxConns = 1; h.active.Add(1) },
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
	for _, ours := range []bool{false, true} {
		old, now := echKey(t, 1, publicName), echKey(t, 2, publicName)
		keys := []tls.EncryptedClientHelloKey{old}
		var mu sync.Mutex
		s := newSite(t, func(c *tls.Config) {
			c.GetEncryptedClientHelloKeys = func(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
				mu.Lock()
				defer mu.Unlock()
				return keys, nil
			}
		})
		c := config.MITM{}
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
		// new one, and with that it gets through too.
		h.mu.Lock()
		h.fronts = nil
		h.mu.Unlock()
		issuer, tries, err := h.visit(t, configList(old), nil)
		h.wantHidden(t, issuer, false, err)
		if tries != 2 {
			t.Fatalf("%d hellos", tries)
		}
	}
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
			// The made-up key is turned down, by whoever has the certificate.
			var rej *tls.ECHRejectionError
			if !errors.As(err, &rej) && !(behind && !listed) {
				t.Fatalf("listed %v, behind another name %v: %v", listed, behind, err)
			}
			if h.HiddenQUIC(h.app, 0, secretName) != listed || !h.HiddenQUIC(h.app, 0, "unknown.example") {
				t.Fatal("QUIC")
			}
		}
	}
}
