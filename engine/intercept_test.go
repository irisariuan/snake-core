package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/mitm"
	"github.com/irisariuan/snake-core/sni"
)

const secure = "203.0.113.10:443" // video.example

// mitmRig is a rig whose far sides on port 443 are secure sites, which say
// how they were reached. Every site is intercepted, unless listed.
func mitmRig(t *testing.T, sites ...string) (*rig, *mitm.Proxy) {
	t.Helper()
	if sites == nil {
		sites = []string{"*"}
	}
	r := newRig(t, []config.Policy{{ID: 1, Name: "Video", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"video.example", "netflix.com"}}})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"video.example", "plain.example", "carrier.example"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	r.w.secure = func(via string) net.Conn {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		defer ln.Close()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			panic(err)
		}
		far, err := ln.Accept()
		if err != nil {
			panic(err)
		}
		go func() {
			s := tls.Server(far, conf)
			b := make([]byte, 16)
			if _, err := s.Read(b); err == nil {
				io.WriteString(s, via)
			}
			s.Close()
		}()
		return c
	}
	m := &mitm.Proxy{Path: filepath.Join(t.TempDir(), "ca.pem"), Roots: roots}
	if err := m.Configure(config.MITM{On: true, Domains: sites}); err != nil {
		t.Fatal(err)
	}
	r.e.SetMITM(m)
	return r, m
}

// browse opens a secure connection: whether Snake's certificate came, and
// the way the site was reached.
func (r *rig) browse(t *testing.T, dst, name string) (ours bool, via string) {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	s := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	io.WriteString(s, "hello")
	b, err := io.ReadAll(s)
	if err != nil {
		t.Fatal(err)
	}
	return strings.HasPrefix(s.ConnectionState().PeerCertificates[0].Issuer.CommonName, "Snake CA"), string(b)
}

func TestInterceptedKeepsItsWay(t *testing.T) {
	r, m := mitmRig(t, "example", "!plain.example")
	r.lookup(t, "video.example")
	since := newest(r.e)
	if ours, via := r.browse(t, secure, "video.example"); !ours || via != "tokyo" {
		t.Fatalf("intercepted %v, by %q", ours, via)
	}
	if rec := last(t, r.e, since, secure); !rec.Intercepted || rec.Via != "tokyo" || rec.Error != "" {
		t.Fatalf("record: %+v", rec)
	}
	// Whether the name can be hidden was asked the same way.
	r.w.mu.Lock()
	asked := slices.Clone(r.w.asked)
	r.w.mu.Unlock()
	if asked[len(asked)-1] != "tokyo video.example" || slices.Contains(asked, "direct video.example") {
		t.Fatalf("asked %v", asked)
	}
	r.lookup(t, "plain.example")
	since = newest(r.e)
	if ours, via := r.browse(t, "198.51.100.20:443", "plain.example"); ours || via != "direct" {
		t.Fatalf("not listed: intercepted %v, by %q", ours, via)
	}
	if rec := last(t, r.e, since, "198.51.100.20:443"); rec.Intercepted {
		t.Fatalf("record: %+v", rec)
	}
	// A pause pauses it, and off is off.
	r.e.SetPause(Pause{On: true, Until: time.Now().Add(time.Hour)})
	if ours, _ := r.browse(t, secure, "video.example"); ours {
		t.Fatal("intercepted during a pause")
	}
	r.e.SetPause(Pause{})
	if ours, _ := r.browse(t, secure, "video.example"); !ours {
		t.Fatal("not after the pause")
	}
	m.Configure(config.MITM{Domains: []string{"*"}})
	if ours, _ := r.browse(t, secure, "video.example"); ours {
		t.Fatal("intercepted while off")
	}
}

// Devices that this computer serves have not been given the certificate.
func TestDevicesAreNotIntercepted(t *testing.T) {
	r, _ := mitmRig(t)
	r.lookup(t, "video.example")
	r.e.SetDevices(func(netip.Addr) (string, bool) { return "phone", true })
	if ours, via := r.browse(t, secure, "video.example"); ours || via == "" {
		t.Fatalf("intercepted %v, by %q", ours, via)
	}
}

func TestQUICToInterceptedSites(t *testing.T) {
	r, m := mitmRig(t, "www.netflix.com")
	say := func(what string) string {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.77:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(c, what)
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		return string(b[:n])
	}
	initial := quicInitial(t)
	if got := say(initial); got != "" || m.Status().QUICDropped == 0 {
		t.Fatalf("%.20q", got)
	}
	if got := say("hello"); got != "direct:hello" {
		t.Fatalf("not QUIC: %q", got)
	}
	m.Configure(config.MITM{On: true, Domains: []string{"other.example"}})
	if got := say(initial); got != "direct:"+initial {
		t.Fatalf("not listed: %.20q", got)
	}
}

// A made-up ECH extension does not keep a browser's sites from being
// intercepted; a real one is left alone.
func TestHiddenNamesAreLeftAlone(t *testing.T) {
	r, _ := mitmRig(t)
	r.lookup(t, "video.example")
	dst := netip.MustParseAddrPort(secure)
	for _, c := range []struct {
		name  string
		known []string
		ech   bool
		want  bool
	}{
		{"video.example", nil, false, false},
		{"video.example", nil, true, false},
		{"carrier.example", nil, true, true},
		{"carrier.example", nil, false, false},
		{"carrier.example", []string{"carrier.example"}, true, false}, // the system says so
		{"edge.cdn.example", nil, true, true},                         // an alias is no name a program connects to
	} {
		if got := r.e.hidesName(sni.Hello{ServerName: c.name, ECH: c.ech}, c.known, dst); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// When the site's side cannot be opened again, the program is not left
// waiting.
func TestInterceptedSiteGone(t *testing.T) {
	r, m := mitmRig(t)
	m.Roots = x509.NewCertPool() // no site can be vouched for: each is dialled again
	r.lookup(t, "video.example")
	if ours, via := r.browse(t, secure, "video.example"); ours || via != "tokyo" {
		t.Fatalf("intercepted %v, by %q", ours, via)
	}
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	since := newest(r.e) - 1
	if err := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true}).HandshakeContext(context.Background()); err == nil {
		t.Fatal("it was carried another way")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("left waiting")
	}
	if rec := last(t, r.e, since, secure); rec.Error == "" || rec.Intercepted {
		t.Fatalf("record: %+v", rec)
	}
}
