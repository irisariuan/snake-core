package intercept

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/mitm"
	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake-core/shared/sni"
)

// echKey makes an ECH key pair and its ECHConfig (draft-ietf-tls-esni /
// RFC 9849 layout: version 0xfe0d, HpkeKeyConfig, maximum_name_length,
// public_name, extensions) for X25519, HKDF-SHA256, AES-128-GCM.
func echKey(t testing.TB, id uint8, publicName string) tls.EncryptedClientHelloKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	var c []byte
	c = append(c, id)
	c = binary.BigEndian.AppendUint16(c, 0x0020) // KEM: DHKEM(X25519, HKDF-SHA256)
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)      // cipher suites length
	c = binary.BigEndian.AppendUint16(c, 0x0001) // KDF: HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // AEAD: AES-128-GCM
	c = append(c, 32)                            // maximum_name_length
	c = append(c, uint8(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // extensions
	cfg := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(c)))
	cfg = append(cfg, c...)
	return tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: k.Bytes(), SendAsRetry: true}
}

func configList(keys ...tls.EncryptedClientHelloKey) []byte {
	var all []byte
	for _, k := range keys {
		all = append(all, k.Config...)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(all))), all...)
}

// site is a TLS server that speaks ECH: its certificate covers the secret
// name and the public (outer) name.
type site struct {
	ln    net.Listener
	roots *x509.CertPool
	mu    sync.Mutex
	seen  []tls.ConnectionState
}

const (
	secretName = "secret.example"
	publicName = "public.example"
)

func newSite(t *testing.T, more func(*tls.Config), keys ...tls.EncryptedClientHelloKey) *site {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "public web CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: secretName}, DNSNames: []string{secretName, publicName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, lt, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	s := &site{roots: x509.NewCertPool()}
	s.roots.AddCert(caCert)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2", "http/1.1"},
		EncryptedClientHelloKeys: keys}
	if more != nil {
		more(cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				s.mu.Lock()
				s.seen = append(s.seen, tc.ConnectionState())
				s.mu.Unlock()
				buf := make([]byte, 1024)
				for {
					n, err := tc.Read(buf)
					if say := string(buf[:n]); say == "cut" || say == "bye" {
						tc.Write([]byte("HTTP"))
						if say == "bye" {
							tc.Close()
						}
						return
					}
					if n > 0 {
						_, _ = tc.Write(bytes.ToUpper(buf[:n]))
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

func (s *site) states() []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.seen...)
}

// dnsAnswer builds an answer with HTTPS records for name.
func dnsAnswer(t *testing.T, q []byte, recs ...dnsmessage.HTTPSResource) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		t.Fatal(err)
	}
	qs, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(qs)
	_ = b.StartAnswers()
	for _, r := range recs {
		if err := b.HTTPSResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 300}, r); err != nil {
			t.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var browser = config.App{Path: "/Applications/Browser"}

// rig is a proxy in front of a site: what the proxy leaves alone is joined
// with the site.
type rig struct {
	*Proxy
	s   *site
	ln  net.Listener
	app config.App
	to  string // where a redirect: rule of policy 1 leads
	// sendsECH: the app's hellos count as having the ECH extension.
	sendsECH bool
	more     func(*Request)
}

func newRig(t *testing.T, s *site, c everywhere) *rig {
	t.Helper()
	r := &rig{Proxy: &Proxy{Path: filepath.Join(t.TempDir(), "ca.pem"), Roots: s.roots}, s: s, app: browser}
	c.On = true
	if !slices.ContainsFunc(c.Sites, func(l string) bool { return !strings.Contains(l, ":") }) {
		c.Sites = append([]string{"**.example"}, c.Sites...)
	}
	if err := r.Configure(c.with(nil)); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.ln.Close() })
	go func() {
		for {
			c, err := r.ln.Accept()
			if err != nil {
				return
			}
			go r.carry(c)
		}
	}()
	return r
}

func (r *rig) carry(c net.Conn) {
	defer c.Close()
	dial := func(context.Context) (net.Conn, error) { return net.Dial("tcp", r.s.ln.Addr().String()) }
	h, whole, in := sni.TCPHello(c)
	up, err := dial(context.Background())
	if err != nil || !whole {
		return
	}
	policy := 0
	if r.to != "" {
		policy = 1
	}
	if r.Wants(r.app, policy, h.ServerName) {
		var done bool
		q := Request{App: r.app, Policy: policy, Ended: r.Ended(), To: r.to, Name: h.ServerName, ALPN: h.ALPN, ECH: r.sendsECH, Client: in, Up: up, Redial: dial,
			Later: func(ctx context.Context) (net.Conn, Ask, error) { c, err := dial(ctx); return c, nil, err }}
		if r.more != nil {
			r.more(&q)
		}
		if up, done, err = r.Intercept(q); done || err != nil {
			return
		}
	}
	go func() { io.Copy(up, in); up.Close() }()
	io.Copy(c, up)
}

// get connects as an app that trusts roots: who issued the certificate it
// got, and the site's answer.
func (r *rig) get(roots *x509.CertPool) (issuer, answer string, err error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.ln.Addr().String(),
		&tls.Config{ServerName: secretName, RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	_, err = io.ReadFull(c, b)
	return c.ConnectionState().PeerCertificates[0].Issuer.CommonName, string(b), err
}

func (r *rig) trusted() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(r.CA().Cert)
	return p
}

func (r *rig) wait(t *testing.T, what string, ok func(Status) bool) Status {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s := r.Status()
		if ok(s) {
			return s
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %+v", what, s)
		}
	}
}

func (r *rig) want(t *testing.T, roots *x509.CertPool, ours bool) {
	t.Helper()
	issuer, answer, err := r.get(roots)
	if err != nil || answer != "HELLO" || strings.HasPrefix(issuer, "Snake CA") != ours {
		t.Fatalf("issuer %q, answer %q, %v; want Snake's certificate: %v", issuer, answer, err, ours)
	}
}

func TestHiddenName(t *testing.T) {
	k := echKey(t, 1, publicName)
	r := newRig(t, newSite(t, nil, k), everywhere{ECHOnly: true})
	r.ech.Put(secretName, configList(k), time.Hour, time.Now())
	r.want(t, r.trusted(), true)
	if st := r.s.states(); len(st) != 1 || !st[0].ECHAccepted || st[0].NegotiatedProtocol != "h2" {
		t.Fatalf("the site saw %+v", st)
	}
	if s := r.wait(t, "it ends", func(s Status) bool { return s.Active == 0 }); s.Intercepted != 1 || s.Hidden != 1 || len(s.List) != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestNoECH(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{ECHOnly: true})
	r.ech.Put(secretName, nil, time.Hour, time.Now())
	r.want(t, r.s.roots, false)
	if s := r.Status(); s.NoECH != 1 || s.Intercepted != 0 {
		t.Fatalf("%+v", s)
	}
	r.Configure(everywhere{On: true, Sites: []string{"*"}}.with(nil))
	r.want(t, r.trusted(), true)
	if s := r.Status(); s.Intercepted != 1 || s.Hidden != 0 {
		t.Fatalf("%+v", s)
	}
}

// The site could hide its name, and the settings say to leave that.
func TestLeftReadable(t *testing.T) {
	k := echKey(t, 1, publicName)
	for _, only := range []bool{false, true} {
		r := newRig(t, newSite(t, nil, k), everywhere{ECHAsSent: true, ECHOnly: only})
		r.ech.Put(secretName, configList(k), time.Hour, time.Now())
		r.want(t, r.trusted(), true)
		if st := r.s.states(); len(st) != 1 || st[0].ECHAccepted != only {
			t.Fatalf("only %v: the site saw %+v", only, st)
		}
		// So does what is opened later, or for a request sent again.
		up, err := r.site(r.app, secretName, []string{"http/1.1"}, nil, func(context.Context) (net.Conn, error) { return net.Dial("tcp", r.s.ln.Addr().String()) }, false).Open(t.Context())
		if err != nil || up.ConnectionState().ECHAccepted != only {
			t.Fatalf("only %v: later: %v", only, err)
		}
		up.Close()
	}
	// The app would have hidden the name, had its keys not been taken out.
	r := newRig(t, newSite(t, nil, k), everywhere{ECHAsSent: true, OpenECH: true})
	if answer := httpsRecord(t, configList(k)); bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
		t.Fatal("not taken out")
	}
	r.want(t, r.trusted(), true)
	if st := r.s.states(); len(st) != 1 || !st[0].ECHAccepted {
		t.Fatalf("a hidden name was shown: %+v", st)
	}
}

func TestStaleECH(t *testing.T) {
	old, now := echKey(t, 1, publicName), echKey(t, 2, publicName)
	r := newRig(t, newSite(t, nil, now), everywhere{ECHOnly: true})
	r.ech.Put(secretName, configList(old), time.Hour, time.Now())
	r.want(t, r.trusted(), true)
	if s := r.Status(); s.Hidden != 1 {
		t.Fatalf("new keys: %+v", s)
	}
	// Switched off at the site.
	for _, only := range []bool{true, false} {
		r = newRig(t, newSite(t, nil), everywhere{ECHOnly: only})
		r.ech.Put(secretName, configList(old), time.Hour, time.Now())
		roots := r.trusted()
		if only {
			roots = r.s.roots
		}
		r.want(t, roots, !only)
		if cfg, ok := r.ech.Get(secretName, time.Now()); !ok || cfg != nil {
			t.Fatal("not remembered")
		}
	}
}

// Snake does not vouch for a site it cannot verify itself.
func TestBadSiteCertificate(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{BlockRefused: true})
	r.Roots = x509.NewCertPool()
	if _, _, err := r.get(r.trusted()); err == nil {
		t.Fatal("hidden from the app")
	}
	r.want(t, r.s.roots, false)
	// Not tried again for each connection, but soon.
	if s := r.Status(); s.Intercepted != 0 || s.SiteErr != 1 || len(s.List) != 1 || s.List[0].Blocked || time.Until(s.List[0].Until) > badSiteFor {
		t.Fatalf("%+v", s)
	}
	r.Roots = r.s.roots
	r.now = func() time.Time { return time.Now().Add(badSiteFor + time.Second) }
	r.want(t, r.trusted(), true)
}

func TestSiteAsksForClientCertificate(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		r := newRig(t, newSite(t, func(c *tls.Config) { c.ClientAuth, c.MaxVersion = tls.RequestClientCert, v }), everywhere{BlockRefused: true})
		r.want(t, r.s.roots, false)
		r.want(t, r.s.roots, false) // it is never blocked for it
		if s := r.Status(); len(s.List) != 1 || s.List[0].Blocked || s.Refused != 0 {
			t.Fatalf("%+v", s)
		}
	}
}

func TestAppRefuses(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	if _, _, err := r.get(r.s.roots); err == nil {
		t.Fatal("accepted")
	}
	s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 })
	if s.List[0].Name != secretName || s.List[0].App.Path != browser.Path || s.List[0].Blocked {
		t.Fatalf("%+v", s.List)
	}
	if r.Wants(browser, 0, secretName) || !r.Wants(browser, 0, "other.example") || !r.Wants(config.App{Path: "/other"}, 0, secretName) {
		t.Fatal("it holds for one app and one name")
	}
	r.want(t, r.s.roots, false)
	r.now = func() time.Time { return time.Now().Add(passFor + time.Minute) }
	if !r.Wants(browser, 0, secretName) {
		t.Fatal("after a day")
	}
	r.now = nil

	// Blocked instead.
	r = newRig(t, newSite(t, nil), everywhere{BlockRefused: true})
	r.get(r.s.roots)
	if s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 }); !s.List[0].Blocked {
		t.Fatalf("%+v", s.List)
	}
	if !r.DropsQUIC(context.Background(), browser, 0, secretName, nil) {
		t.Fatal("QUIC is a way around")
	}
	if _, _, err := r.get(r.s.roots); err == nil {
		t.Fatal("not blocked")
	}
	r.Forget()
	r.want(t, r.trusted(), true)
}

// firefox is a connection of a program that says that it does not know the
// authority, as Firefox does; crypto/tls only calls the certificate bad.
type firefox struct{ net.Conn }

func (c firefox) Write(b []byte) (int, error) {
	if bytes.Equal(b, []byte{21, 3, 3, 0, 2, 2, 42}) { // bad_certificate, in clear until TLS 1.3
		b = []byte{21, 3, 3, 0, 2, 2, 48} // unknown_ca
	}
	return c.Conn.Write(b)
}

func (r *rig) refuseCA(t *testing.T, name string) {
	t.Helper()
	c, err := net.Dial("tcp", r.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tls.Client(firefox{c}, &tls.Config{ServerName: name, RootCAs: r.s.roots, MaxVersion: tls.VersionTLS12}).Handshake(); err == nil {
		t.Fatal("accepted")
	}
}

// An app that does not know the authority is left alone everywhere, not
// after an error at each site.
func TestAppDoesNotKnowAuthority(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	r.refuseCA(t, secretName)
	s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 })
	if s.List[0].Name != "*" || s.List[0].App.Path != browser.Path || s.List[0].Blocked {
		t.Fatalf("%+v", s.List)
	}
	if r.Wants(browser, 0, secretName) || r.Wants(browser, 0, "other.example") || !r.Wants(config.App{Path: "/other"}, 0, secretName) {
		t.Fatal("it holds for one app and all its sites")
	}
	r.want(t, r.s.roots, false)
	r.now = func() time.Time { return time.Now().Add(passFor + time.Minute) }
	if !r.Wants(browser, 0, "other.example") {
		t.Fatal("after a day")
	}
	r.now = nil

	// It accepted the certificate before: it has another list for this one.
	r = newRig(t, newSite(t, nil), everywhere{})
	r.want(t, r.trusted(), true)
	r.refuseCA(t, secretName)
	if s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 }); s.List[0].Name != secretName {
		t.Fatalf("%+v", s.List)
	}
	if !r.Wants(browser, 0, "other.example") {
		t.Fatal("the other sites are left alone too")
	}

	// Nobody knows which app it was: it may have been any.
	r = newRig(t, newSite(t, nil), everywhere{})
	r.app = config.App{}
	r.refuseCA(t, secretName)
	if s := r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 }); s.List[0].Name != secretName {
		t.Fatalf("%+v", s.List)
	}
}

// With BlockRefused, nothing of an app that does not know the authority
// gets through, until it does.
func TestAppDoesNotKnowAuthorityBlocked(t *testing.T) {
	c := everywhere{BlockRefused: true}
	r := newRig(t, newSite(t, nil), c)
	r.refuseCA(t, secretName)
	listed := func(s Status) bool { return len(s.List) == 1 && s.List[0].Name == secretName && s.List[0].Blocked }
	r.wait(t, "listed", listed)
	if !r.DropsQUIC(context.Background(), browser, 0, secretName, nil) {
		t.Fatal("QUIC is a way around")
	}
	r.refuseCA(t, secretName)
	n := uint64(1)
	r.wait(t, "counted", func(s Status) bool { return s.Refused == n })
	shut := func(what string) {
		t.Helper()
		if iss, _, err := r.get(r.s.roots); err == nil {
			t.Fatalf("%s: reached the site: %q", what, iss)
		}
		n++
		r.wait(t, what, func(s Status) bool { return s.Refused == n && listed(s) })
	}
	// Where the certificate cannot be offered.
	r.Limit(1)
	r.active.Add(1)
	shut("busy")
	r.active.Add(-1)
	r.Limit(0)
	roots := r.Roots
	r.Roots = x509.NewCertPool()
	shut("the site cannot be vouched for")
	r.Roots = roots
	only := c
	only.On, only.Sites, only.ECHOnly = true, []string{"**.example"}, true
	if err := r.Configure(only.with(nil)); err != nil {
		t.Fatal(err)
	}
	shut("the site has no ECH")
	if !r.DropsQUIC(context.Background(), browser, 0, secretName, nil) {
		t.Fatal("QUIC is a way around without ECH")
	}
	only.ECHOnly = false
	if err := r.Configure(only.with(nil)); err != nil {
		t.Fatal(err)
	}
	r.want(t, r.trusted(), true)
	r.wait(t, "forgotten", func(s Status) bool { return len(s.List) == 0 })

	// Refused on one connection while another waits for the site, which
	// then cannot be vouched for.
	r = newRig(t, newSite(t, nil), c)
	r.Roots = x509.NewCertPool()
	k := keyOf(browser, secretName)
	up, _ := net.Dial("tcp", r.s.ln.Addr().String())
	here, there := net.Pipe()
	defer there.Close()
	_, done, _ := r.Intercept(Request{App: browser, Name: secretName, Client: here, Up: up, Redial: func(context.Context) (net.Conn, error) {
		return net.Dial("tcp", r.s.ln.Addr().String())
	}, Ask: func(context.Context, string, []byte) []byte {
		r.letPass(k, pass{app: browser, unknown: true}, passFor)
		return nil
	}})
	if !done || !r.blocks(k) {
		t.Fatalf("done %v, %+v", done, r.Status().List)
	}

	// Every site was left alone, and now it is to be blocked.
	r = newRig(t, newSite(t, nil), everywhere{})
	r.refuseCA(t, secretName)
	r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 && s.List[0].Name == "*" })
	only.ECHOnly = false
	if err := r.Configure(only.with(nil)); err != nil {
		t.Fatal(err)
	}
	if !r.Wants(browser, 0, secretName) || len(r.Status().List) != 0 {
		t.Fatal("still left alone")
	}
	if _, _, err := r.get(r.s.roots); err == nil {
		t.Fatal("reached the site")
	}
}

// One that goes away in the middle is not taken to refuse at once.
func TestAppHangsUp(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	hello := func() {
		c, err := net.Dial("tcp", r.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// The hello alone.
		a, b := net.Pipe()
		go tls.Client(a, &tls.Config{ServerName: secretName}).Handshake()
		buf := make([]byte, 4096)
		n, _ := b.Read(buf)
		b.Close()
		c.Write(buf[:n])
		c.Read(buf)
	}
	for i := 1; i <= silentStrikes; i++ {
		if !r.Wants(browser, 0, secretName) {
			t.Fatalf("let through after %d", i-1)
		}
		hello()
		r.wait(t, "counted", func(s Status) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.strikes[keyOf(browser, secretName)] == i || len(r.pass) == 1
		})
	}
	if r.Wants(browser, 0, secretName) {
		t.Fatal("still intercepted")
	}
}

// A connection that Snake itself ends says nothing about the app.
func TestOursNotSilent(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	r.more = func(q *Request) { q.Ours = func() bool { return true } }
	for range silentStrikes + 1 {
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.trusted()})
		if err != nil {
			t.Fatal(err)
		}
		r.wait(t, "carried", func(s Status) bool { return s.Active > 0 })
		c.Close()
		r.wait(t, "over", func(s Status) bool { return s.Active == 0 })
	}
	if !r.Wants(browser, 0, secretName) {
		t.Error("let through")
	}
}

// Nor about the site, when its handshake was under way.
func TestOursNotSite(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	r.more = func(q *Request) {
		q.Up.Close()
		q.Ours = func() bool { return true }
	}
	if c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.trusted()}); err == nil {
		c.Close()
		t.Fatal("it was ended")
	}
	if !r.Wants(browser, 0, secretName) {
		t.Error("let through")
	}
}

// Programs open spare connections and never use them.
func TestSpareConnections(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{BlockRefused: true})
	open := func() *tls.Conn {
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.trusted()})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	spare := func() {
		c := open()
		r.wait(t, "carried", func(s Status) bool { return s.Active > 0 })
		c.Close()
	}
	spare()
	spare()
	used := open()
	defer used.Close()
	b := make([]byte, 5)
	used.Write([]byte("hello"))
	if _, err := io.ReadFull(used, b); err != nil {
		t.Fatal(err)
	}
	for range silentStrikes + 1 {
		spare()
	}
	r.wait(t, "over", func(s Status) bool { return s.Active == 1 })
	if !r.Wants(browser, 0, secretName) || len(r.Status().List) != 0 {
		t.Fatalf("taken to refuse: %+v", r.Status().List)
	}
	used.Close()
	r.wait(t, "over", func(s Status) bool { return s.Active == 0 })
	for range silentStrikes {
		spare()
	}
	r.wait(t, "listed", func(s Status) bool { return len(s.List) == 1 })
}

// A site that ends connections nobody used is not an app that refuses the
// certificate.
func TestSiteEndsUnusedConnections(t *testing.T) {
	var cfg *tls.Config
	s := newSite(t, func(c *tls.Config) { cfg = c })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { tls.Server(c, cfg).Handshake(); c.Close() }()
		}
	}()
	r := newRig(t, &site{ln: ln, roots: s.roots}, everywhere{})
	for range silentStrikes + 1 {
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.trusted()})
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, c) // until the site has ended it
		c.Close()
	}
	r.wait(t, "over", func(s Status) bool { return s.Active == 0 })
	if got := r.Status(); len(got.List) != 0 || !r.Wants(browser, 0, secretName) {
		t.Fatalf("taken to refuse: %+v", got.List)
	}
}

// Nor is an app whose unused connections Snake itself ends, for new rules to
// apply to them.
func TestNewRulesEndUnusedConnections(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	for range silentStrikes {
		c, err := tls.Dial("tcp", r.ln.Addr().String(), &tls.Config{ServerName: secretName, RootCAs: r.trusted(), NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	r.wait(t, "relayed", func(Status) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		n := 0
		for o := range r.open {
			if o.stop != nil {
				n++
			}
		}
		return n == silentStrikes
	})
	if err := r.Configure(everywhere{On: true, Sites: []string{"**.example"}, Rules: []config.ContentRule{
		{Direction: "download", Where: "body", Pattern: "x", Action: "record"}}}.with(nil)); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "over", func(s Status) bool { return s.Active == 0 })
	if got := r.Status(); len(got.List) != 0 || !r.Wants(browser, 0, secretName) {
		t.Fatalf("taken to refuse: %+v", got.List)
	}
}

func TestTooMany(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	r.Limit(1)
	r.active.Store(1)
	r.want(t, r.s.roots, false)
	if s := r.Status(); s.Busy != 1 || s.Active != 1 {
		t.Fatalf("%+v", s)
	}
}

// A connection the site's side cuts off does not end for the app as if all
// had arrived.
func TestCutOff(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{})
	for _, say := range []string{"cut", "bye"} {
		raw, err := net.Dial("tcp", r.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		n := mitm.Watch(raw)
		c := tls.Client(n, &tls.Config{ServerName: secretName, RootCAs: r.trusted()})
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte(say))
		b, _ := io.ReadAll(c)
		if string(b) != "HTTP" || n.Cut() != (say == "cut") {
			t.Fatalf("%s: %q, cut off: %v", say, b, n.Cut())
		}
	}
}

func TestAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	m := &Proxy{Path: path}
	if err := m.Configure(everywhere{Sites: []string{"*"}}.with(nil)); err != nil || m.CA() != nil || m.On(0) {
		t.Fatalf("made while off: %v", err)
	}
	if err := m.Configure(everywhere{On: true, Sites: []string{"*"}}.with(nil)); err != nil || !m.On(0) {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	ca := m.CA()
	again, err := LoadCA(path)
	if err != nil || !again.Cert.Equal(ca.Cert) {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 60) + ".www.example.com"
	for _, name := range []string{"www.example.com", long} {
		l, err := ca.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(again.Cert)
		if _, err := l.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatal(err)
		}
		if l2, _ := ca.Leaf(name); l2 != l {
			t.Fatal("made again")
		}
	}
	if p := string(ca.MobileConfig()); !strings.Contains(p, "com.apple.security.root") || strings.Contains(p, "PRIVATE") {
		t.Fatal(p)
	}
	if n, err := m.NewCA(); err != nil || n.Cert.Equal(ca.Cert) || m.CA() != n {
		t.Fatal(err)
	}
	// Without a clock nothing is made nor used.
	then := func() time.Time { return time.Date(2018, 5, 5, 0, 0, 0, 0, time.UTC) }
	m.CA().Now = then
	if m.On(0) || m.Status().Problem == "" {
		t.Fatal("on without a clock")
	}
	if _, err := CreateCA(path, then()); err == nil {
		t.Fatal("made without a clock")
	}
	// A damaged file is not replaced without asking.
	os.WriteFile(path, []byte("x"), 0o600)
	m = &Proxy{Path: path}
	if err := m.Configure(everywhere{On: true, Sites: []string{"*"}}.with(nil)); err == nil || m.On(0) || m.Status().Problem == "" {
		t.Fatalf("%v %+v", err, m.Status())
	}
	if _, err := m.NewCA(); err != nil || !m.On(0) || m.Status().Problem != "" {
		t.Fatalf("%v %+v", err, m.Status())
	}
}

func TestECHIsCached(t *testing.T) {
	want := []byte{0, 4, 1, 2, 3, 4}
	asked := 0
	ask := func(ctx context.Context, network string, q []byte) []byte {
		asked++
		r := dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}
		r.SetParam(dnsmessage.SVCParamECH, want)
		return dnsAnswer(t, q, dnsmessage.HTTPSResource{SVCBResource: r})
	}
	m := &Proxy{}
	for range 2 {
		if got := m.echOf(context.Background(), ask, "cdn.example"); !bytes.Equal(got, want) || asked != 1 {
			t.Fatalf("ECH: %v, asked %d times", got, asked)
		}
	}
}

// While a site cannot be looked up its last keys hide the name, unless the
// site or a later answer said that it has none.
func TestECHKeptWhileLookupsFail(t *testing.T) {
	k := echKey(t, 1, publicName)
	r := newRig(t, newSite(t, nil, k), everywhere{})
	now := time.Now()
	r.now = func() time.Time { return now }
	answer := httpsRecord(t, configList(k))
	r.more = func(q *Request) {
		q.Ask = func(_ context.Context, _ string, b []byte) []byte {
			if answer == nil {
				return nil
			}
			return append(b[:2:2], answer[2:]...)
		}
	}
	r.want(t, r.trusted(), true)
	answer = nil
	for range 3 {
		now = now.Add(2 * time.Hour)
		r.want(t, r.trusted(), true)
	}
	now = now.Add(2 * time.Hour)
	if r.echOf(t.Context(), nil, secretName) == nil {
		t.Fatal("not where nobody can be asked")
	}
	for _, s := range r.s.states() {
		if !s.ECHAccepted {
			t.Fatal("the name went out in clear")
		}
	}
	now = now.Add(18 * time.Hour) // a day after its time was over, however often it was used since
	if r.echOf(t.Context(), nil, secretName) != nil {
		t.Fatal("kept forever")
	}
	r.ech.Put(secretName, configList(k), time.Minute, now)
	r.ech.Put(secretName, nil, time.Minute, now)
	now = now.Add(time.Hour)
	r.want(t, r.trusted(), true)
	if st := r.s.states(); st[len(st)-1].ECHAccepted {
		t.Fatal("keys that the site no longer has")
	}
}

func TestSiteRules(t *testing.T) {
	m := &Proxy{Path: filepath.Join(t.TempDir(), "ca.pem")}
	set := func(rules ...string) {
		t.Helper()
		if err := m.Configure(everywhere{On: true, Sites: rules}.with(nil)); err != nil {
			t.Fatal(err)
		}
	}
	if set("!~bank"); m.On(0) {
		t.Error("on with nothing to open")
	}
	set("=example.com", "**.shop.test", "!~bank")
	for name, want := range map[string]bool{"example.com": true, "www.example.com": false, "a.b.shop.test": true, "mybank.shop.test": false, "": false} {
		if m.Wants(browser, 0, name) != want {
			t.Errorf("%q: want %v", name, want)
		}
	}
}

// A policy's list counts for the connections it takes, and leaves out what it
// says.
func TestPolicyLists(t *testing.T) {
	m := &Proxy{Path: filepath.Join(t.TempDir(), "ca.pem")}
	own := lists(map[int][]string{1: {"a.test", "!x.shop.test", "drop:b.test/ads", "record:*;text:s"}, 2: {"**", "!bank.test"}, 3: {"!only.test"}})
	set := func(sites ...string) {
		t.Helper()
		if err := m.Configure(everywhere{On: true, Sites: sites}.with(own)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		got := ""
		for p := range 5 {
			for _, n := range []string{"a", "b", "x.shop", "bank", "only"} {
				if m.Wants(browser, p, n+".test") {
					got += fmt.Sprintf(" %d%s", p, n)
				}
			}
		}
		if got = strings.TrimSpace(got); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	set()
	check("1a 1b 2a 2b 2x.shop 2only")
	if m.On(0) || !m.On(1) || m.On(3) {
		t.Error("a policy's list counts for others")
	}
	set("shop.test", "!b.test")
	check("0x.shop 1a 2a 2x.shop 2only 3x.shop 4x.shop")
	set("!b.test") // that alone says something too
	check("1a 2a 2x.shop 2only")
	set("*", "!b.test")
	check("0a 0x.shop 0bank 0only 1a 1bank 1only 2a 2x.shop 2only 3a 3x.shop 3bank 4a 4x.shop 4bank 4only")
	set("record:a.test")
	c := m.cfg.Load()
	for _, w := range []struct {
		policy int
		name   string
		want   int
	}{{0, "a.test", 1}, {1, "a.test", 8}, {1, "b.test", 8}, {2, "b.test", 0}} {
		s, n := c.rulesFor(w.policy, browser, w.name), 0
		seen := map[int]bool{}
		if s != nil {
			for _, r := range s.Rules {
				n, seen[r.Index] = n+1, true
			}
		}
		if n != w.want || w.want == 8 && len(seen) != 2 {
			t.Errorf("%+v: %d rules, %v", w, n, seen)
		}
	}
	// A policy's content rules are for its connections, before what its lines do,
	// and open nothing.
	rule := func(name string, sites ...string) config.ContentRule {
		return config.ContentRule{Name: name, Direction: "download", Where: "body", Pattern: "x", Action: "block", Sites: sites}
	}
	own[1] = config.Intercept{Lines: own[1].Lines, Content: []config.ContentRule{rule("own", "a.test")}}
	own[4] = config.Intercept{Content: []config.ContentRule{rule("alone")}}
	if err := m.Configure(everywhere{On: true, Rules: []config.ContentRule{rule("all")}}.with(own)); err != nil {
		t.Fatal(err)
	}
	check("1a 1b 2a 2b 2x.shop 2only")
	c = m.cfg.Load()
	for _, w := range []struct {
		policy int
		name   string
		want   string
	}{{0, "a.test", "all"}, {1, "a.test", "all own"}, {1, "b.test", "all"}, {2, "a.test", "all"}} {
		got, seen := []string{}, map[int]bool{}
		for _, r := range c.rulesFor(w.policy, browser, w.name).Rules {
			if r.Pattern == "x" {
				got = append(got, r.Name)
			}
			seen[r.Index] = true
		}
		if strings.Join(got, " ") != w.want || w.name == "a.test" && w.policy == 1 && len(seen) != 3 {
			t.Errorf("%+v: %q, %v", w, got, seen)
		}
	}
	if err := m.Configure(everywhere{Sites: []string{"a.test"}}.with(own)); err != nil || m.On(1) {
		t.Error("opened though it is off")
	}
}

// httpsRecord is an answer with a site's ECH configuration.
func httpsRecord(t *testing.T, cfg []byte) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(secretName + ".")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 300}, Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
			Priority: 1, Target: dnsmessage.MustNewName("."), Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamECH, Value: cfg}}}}}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What was taken out of the answer hides the name on Snake's own connection,
// also later, when it cannot be looked up.
func TestStrippedStaysHidden(t *testing.T) {
	k := echKey(t, 1, publicName)
	r := newRig(t, newSite(t, nil, k), everywhere{OpenECH: true})
	answer := httpsRecord(t, configList(k))
	if bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
		t.Fatal("not taken out")
	}
	r.want(t, r.trusted(), true)
	r.ech = mitm.ECHCache{}
	none := func(context.Context, string, []byte) []byte { return nil }
	if got := r.echOf(t.Context(), none, secretName); !bytes.Equal(got, configList(k)) {
		t.Fatalf("after a failed lookup: %x", got)
	}
	r.want(t, r.trusted(), true)
	for _, s := range r.s.states() {
		if !s.ECHAccepted {
			t.Fatal("the name went out in clear")
		}
	}
	// An app that does not accept the certificate hides the name itself.
	r.letPass(keyOf(r.app, secretName), pass{app: r.app}, time.Hour)
	if !bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
		t.Fatal("taken out for an app that is let through")
	}
}

// A connection that cannot be intercepted does not show a name that was only
// said because the keys were taken out of the answer.
func TestStrippedNeverShown(t *testing.T) {
	k := echKey(t, 1, publicName)
	answer := httpsRecord(t, configList(k))
	for name, broken := range map[string]func(*rig){
		"certificate": func(r *rig) { r.Roots = x509.NewCertPool() },
		"busy":        func(r *rig) { r.Limit(1); r.active.Add(1) },
		"let through": func(r *rig) { r.letPass(keyOf(r.app, secretName), pass{app: r.app, site: true}, time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, newSite(t, nil, k), everywhere{OpenECH: true})
			r.sendsECH = true
			if bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
				t.Fatal("not taken out")
			}
			broken(r)
			if r.Wants(r.app, 0, secretName) {
				if issuer, _, err := r.get(r.s.roots); err == nil {
					t.Fatalf("went through: %s", issuer)
				}
			} else if !r.Exposes(r.app, secretName, true) {
				t.Fatal("would go through")
			}
			for _, s := range r.s.states() {
				if !s.ECHAccepted {
					t.Fatal("the name went out in clear")
				}
			}
			r.active.Store(0)
			r.Forget()
			if !bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
				t.Fatal("the next answer is not whole")
			}
			later := time.Now().Add(mitm.StrippedFor + time.Second)
			r.now = func() time.Time { return later }
			if r.Exposes(r.app, secretName, true) || r.Owes() {
				t.Fatal("still closed when the answer is out of use")
			}
		})
	}
}

// What the site said itself counts more than an answer.
func TestStrippedAfterRejection(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{OpenECH: true}) // it does no ECH any more
	answer := httpsRecord(t, configList(echKey(t, 1, publicName)))
	for range 2 {
		if bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
			t.Fatal("not taken out")
		}
		r.want(t, r.trusted(), true)
		if cfg, known := r.ech.Get(secretName, time.Now()); cfg != nil || !known {
			t.Fatal("old keys are used again")
		}
	}
}

// A name that another one leads to is said for that one, which may not be
// opened.
func TestAliasKeepsKeys(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{OpenECH: true})
	n := dnsmessage.MustNewName("www.unlisted.test.")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 300},
			Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Target: dnsmessage.MustNewName(secretName + ".")}}}}}
	alias, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	r.StripECH(r.app, 0, "www.unlisted.test", alias)
	if answer := httpsRecord(t, configList(echKey(t, 1, publicName))); !bytes.Equal(r.StripECH(r.app, 0, secretName, answer), answer) {
		t.Fatal("taken out")
	}
}

// Closing one app's connections does not change what others are answered,
// unless they look sites up for it, and lasts longer each time.
func TestStrippedPerApp(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{OpenECH: true})
	now := time.Now()
	r.now = func() time.Time { return now }
	answer := httpsRecord(t, configList(echKey(t, 1, publicName)))
	bare := func(app config.App) bool { return !bytes.Equal(r.StripECH(app, 0, secretName, answer), answer) }
	other, system, plain := config.App{Path: "/other"}, config.App{Path: "/resolver"}, config.App{Path: "/plain"}
	r.StripECH(other, 0, "www.unlisted.test", answer) // it asks itself
	if !bare(r.app) || r.Exposes(other, secretName, true) || !bare(r.app) {
		t.Fatal("another app that asks itself counts")
	}
	if !bare(other) || !r.Exposes(other, secretName, true) || bare(other) || !bare(r.app) {
		t.Fatal("not for the one app alone")
	}
	if r.Exposes(plain, secretName, false) || !r.Bare(plain, secretName) {
		t.Fatal("an app that cannot hide names is closed")
	}
	// Its answers are whole now: others that look the site up do not matter.
	for range 4 {
		if now = now.Add(time.Minute); !bare(r.app) {
			t.Fatal("whole for the others")
		}
	}
	r.StripECH(other, 0, secretName, answer)
	if r.Exposes(other, secretName, true) {
		t.Fatal("closed for as long as others look it up")
	}
	now = now.Add(time.Hour)
	for _, long := range []time.Duration{badSiteFor, 4 * badSiteFor, 16 * badSiteFor} {
		if !bare(system) || !r.Exposes(plain, secretName, true) || !r.Exposes(plain, secretName, true) || bare(system) {
			t.Fatal("not for the one that asked for the app")
		}
		if now = now.Add(long - time.Second); bare(system) {
			t.Fatalf("not whole for %v", long)
		}
		now = now.Add(time.Second)
	}
	if !bare(system) {
		t.Fatal("whole for too long")
	}
	r.letPass(keyOf(plain, secretName), pass{app: plain}, passFor)
	r.Exposes(plain, secretName, true)
	if now = now.Add(passFor - time.Second); bare(system) {
		t.Fatal("not for as long as the app is let through")
	}
}

// A site that gave ECH up is not asked with its old keys for long.
func TestStrippedThenNone(t *testing.T) {
	r := newRig(t, newSite(t, nil), everywhere{OpenECH: true})
	now := time.Now()
	r.now = func() time.Time { return now }
	r.StripECH(r.app, 0, secretName, httpsRecord(t, configList(echKey(t, 1, publicName))))
	r.ech = mitm.ECHCache{}
	none := func(_ context.Context, _ string, q []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(q) != nil {
			return nil
		}
		m.Response, m.Additionals = true, nil
		b, _ := m.Pack()
		return b
	}
	if r.echOf(t.Context(), none, secretName) == nil {
		t.Fatal("shown while an app relies on it")
	}
	now = now.Add(mitm.StrippedFor + time.Second)
	if r.echOf(t.Context(), none, secretName) != nil {
		t.Fatal("the old keys are still used")
	}
}

// everywhere are settings whose lines and rules count for the connections of
// every policy of a test, and for those that none takes.
type everywhere struct {
	On, ECHOnly, ECHAsSent, OpenECH, BlockRefused bool
	KeepBodies                                    int64
	Sites                                         []string
	Rules                                         []config.ContentRule
}

// with are the settings and what the policies say; own: what some say besides.
func (e everywhere) with(own map[int]config.Intercept) (config.MITM, map[int]config.Intercept) {
	policies := map[int]config.Intercept{}
	maps.Copy(policies, own)
	for id := range 5 {
		policies[id] = config.Intercept{Lines: sitelist.Everywhere(slices.Concat(e.Sites, own[id].Lines)), Content: slices.Concat(e.Rules, own[id].Content)}
	}
	return config.MITM{On: e.On, ECHOnly: e.ECHOnly, ECHAsSent: e.ECHAsSent, OpenECH: e.OpenECH, BlockRefused: e.BlockRefused, KeepBodies: e.KeepBodies}, policies
}
