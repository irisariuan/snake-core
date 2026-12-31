package engine

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/sitelist"
	"github.com/irisariuan/snake-core/shared/sni"
)

const secure = "203.0.113.10:443" // video.example

// mitmRig is a rig whose far sides on port 443 are secure sites, which say
// how they were reached. Every site is intercepted, unless listed.
func mitmRig(t *testing.T, sites ...string) (*rig, *mitm.Proxy) {
	t.Helper()
	return mitmRigWith(t, true, sites...)
}

func mitmRigWith(t *testing.T, kill bool, sites ...string) (*rig, *mitm.Proxy) {
	t.Helper()
	if sites == nil {
		sites = []string{"*"}
	}
	r := newRig(t, []config.Policy{{ID: 1, Name: "Video", Enabled: true, KillSwitch: config.Ptr(kill), Tunnels: []string{"tokyo"}, Domains: []string{"video.example", "netflix.com"}}})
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
			conf := conf.Clone()
			conf.EncryptedClientHelloKeys = r.w.keys
			s := tls.Server(far, conf)
			b := make([]byte, 16)
			if _, err := s.Read(b); err == nil {
				if strings.HasPrefix(string(b), "GET ") {
					fmt.Fprintf(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(via), via)
					io.Copy(io.Discard, s)
					return
				}
				io.WriteString(s, via)
			}
			s.Close()
		}()
		return c
	}
	m := &mitm.Proxy{Path: filepath.Join(t.TempDir(), "ca.pem"), Roots: roots}
	if err := m.Configure(everywhere{On: true, Sites: sites}.with(nil)); err != nil {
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
	r, m := mitmRig(t, "**.example", "!plain.example")
	r.lookup(t, "video.example")
	since := newest(r.e)
	if ours, via := r.browse(t, secure, "video.example"); !ours || via != "tokyo" {
		t.Fatalf("intercepted %v, by %q", ours, via)
	}
	if rec := last(t, r.e, since, secure); !rec.Intercepted || rec.Conn == 0 || rec.Via != "tokyo" || rec.Error != "" {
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
	if rec := last(t, r.e, since, "198.51.100.20:443"); rec.Intercepted || rec.Conn != 0 {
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
	m.Configure(everywhere{Sites: []string{"*"}}.with(nil))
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
	since := newest(r.e)
	if got := say(initial); got != "" || m.Status().QUICDropped == 0 {
		t.Fatalf("%.20q", got)
	}
	if rec := last(t, r.e, since, "203.0.113.77:443"); rec.Via != "block" || !rec.NoQUIC || rec.Error != "" {
		t.Fatalf("record: %+v", rec)
	}
	// What follows from the same port does not get through on its own.
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.77:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 4096)
	for _, what := range []string{initial, initial[:600], "hello"} {
		io.WriteString(c, what)
		c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := c.Read(b); err == nil {
			t.Fatalf("%.20q", b[:n])
		}
	}
	if got := say("hello"); got != "direct:hello" {
		t.Fatalf("not QUIC: %q", got)
	}
	m.Configure(everywhere{On: true, Sites: []string{"other.example"}}.with(nil))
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
		if got := r.e.hidesName(config.App{}, sni.Hello{ServerName: c.name, ECH: c.ech}, c.known, dst); got != c.want {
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
	m.Forget()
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

// A connection opened again may go another way than the first: its record
// says so.
func TestInterceptedRecordAfterRedial(t *testing.T) {
	r, m := mitmRigWith(t, false, "*")
	m.Roots = x509.NewCertPool()
	r.lookup(t, "video.example")
	since := newest(r.e)
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if rec := last(t, r.e, since, secure); rec.Via != "tokyo" {
		t.Fatalf("record: %+v", rec)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	s := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true})
	io.WriteString(s, "hello")
	if b, err := io.ReadAll(s); err != nil || string(b) != "direct" {
		t.Fatalf("%q %v", b, err)
	}
	if rec := last(t, r.e, since, secure); rec.Via != "direct" {
		t.Fatalf("record: %+v", rec)
	}
}

// A connection that is blocked because the program refused the certificate
// says so.
func TestBlockedRefusalIsRecorded(t *testing.T) {
	r, m := mitmRig(t)
	m.Configure(everywhere{On: true, Sites: []string{"*"}, BlockRefused: true}.with(nil))
	r.lookup(t, "video.example")
	for _, want := range []string{"did not accept", "are blocked"} {
		since := newest(r.e)
		c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if tls.Client(c, &tls.Config{ServerName: "video.example", RootCAs: x509.NewCertPool()}).Handshake() == nil {
			t.Fatal("accepted")
		}
		c.Close()
		for end := time.Now().Add(5 * time.Second); !strings.Contains(last(t, r.e, since, secure).Error, want); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("want %q: %+v", want, last(t, r.e, since, secure))
			}
		}
	}
}

// Only a resolver that knows of a site is asked about it.
func TestResolverOfSite(t *testing.T) {
	r, _ := mitmRig(t)
	r.lookup(t, "video.example")
	if r.e.askFor(config.App{}, "video.example") == nil {
		t.Error("its own resolver is not asked")
	}
	if r.e.askFor(config.App{}, "other.example") != nil {
		t.Error("the resolver of another site is asked")
	}
	r.e.real = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.53")} }
	if r.e.askFor(config.App{}, "other.example") == nil {
		t.Error("the system's resolver is not asked")
	}
	r.e.real = nil
	r.e.NetworkChanged()
	if r.e.askFor(config.App{}, "video.example") != nil {
		t.Error("the resolver of another network is asked")
	}
	// One that is kept while the network changes, as for a held request.
	r.lookup(t, "plain.example")
	kept := r.e.askFor(config.App{}, "plain.example")
	r.e.real = resolver
	r.e.NetworkChanged()
	r.w.mu.Lock()
	r.w.askedAt = nil
	r.w.mu.Unlock()
	kept(t.Context(), "udp", query(t, "plain.example", dnsmessage.TypeA))
	r.w.mu.Lock()
	if len(r.w.askedAt) != 1 || r.w.askedAt[0] != "direct 192.0.2.53" {
		t.Errorf("asked at %q", r.w.askedAt)
	}
	r.w.mu.Unlock()
}

// A hello may arrive without the part that names the site: the name it was
// looked up by counts, also when a made-up ECH extension is in the rest.
func TestQUICHelloWithoutItsName(t *testing.T) {
	r, _ := mitmRig(t, "www.netflix.com")
	dst := netip.MustParseAddrPort("203.0.113.77:443")
	for known, want := range map[string]bool{"www.netflix.com": true, "other.example": false} {
		a, b := net.Pipe()
		go b.Write(quicDatagram(t, "quic_ech_nameless.txt"))
		_, no := r.e.refusesQUIC(config.App{}, 0, []string{known}, dst, a)
		if no != want {
			t.Errorf("%s: refused %v", known, no)
		}
		a.Close()
		b.Close()
	}
}

// quicDatagram reads a file of comments and one datagram in hex.
func quicDatagram(t *testing.T, file string) []byte {
	t.Helper()
	f, err := os.ReadFile("../shared/sni/testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(f), "\n") {
		l = strings.TrimSpace(l) // Windows checks it out with \r\n
		if l != "" && l[0] != '#' {
			b, err := hex.DecodeString(l)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatal("none")
	return nil
}

// A policy's own list opens what that policy takes, and nothing else.
func TestPolicyOpensItsOwn(t *testing.T) {
	r, m := mitmRig(t)
	set := func(general []string, own map[int]config.Intercept) {
		t.Helper()
		if err := m.Configure(everywhere{On: true, Sites: general}.with(own)); err != nil {
			t.Fatal(err)
		}
	}
	try := func(video, plain bool) {
		t.Helper()
		if ours, via := r.browse(t, secure, "video.example"); ours != video || via != "tokyo" {
			t.Fatalf("the policy's: intercepted %v, by %q", ours, via)
		}
		if ours, via := r.browse(t, "198.51.100.20:443", "plain.example"); ours != plain || via != "direct" {
			t.Fatalf("no policy's: intercepted %v, by %q", ours, via)
		}
	}
	r.lookup(t, "video.example")
	r.lookup(t, "plain.example")
	set(nil, map[int]config.Intercept{1: {Lines: []string{"**"}}})
	try(true, false)
	set(nil, map[int]config.Intercept{2: {Lines: []string{"**"}}})
	try(false, false)
	set([]string{"*"}, map[int]config.Intercept{1: {Lines: []string{"!video.example"}}})
	try(false, true)
	// A policy that takes nothing has the list for what no policy takes.
	c := config.Default()
	c.Policies = []config.Policy{{ID: 2, Name: "Rest", Enabled: true, MITM: []string{"*"}}}
	r.e.Set(decide.New(c, nil), nil)
	set(nil, c.Intercepts())
	r.lookup(t, "plain.example")
	if ours, via := r.browse(t, "198.51.100.20:443", "plain.example"); !ours || via != "direct" {
		t.Fatalf("what none takes: intercepted %v, by %q", ours, via)
	}
}

// The keys that hide a site's name are left out of the answers to programs
// here whose connections to it are intercepted, and nowhere else.
func TestOpensECH(t *testing.T) {
	r, m := mitmRig(t)
	_, keys := echKeys(t, "front.example")
	r.w.ech = map[string][]byte{"video.example": keys, "plain.example": keys}
	hides := func(app config.App, name string) bool {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET})
		q, _ := b.Finish()
		resp := r.e.resolve(app, netip.MustParseAddrPort("8.8.8.8:53"), "udp", q)
		if resp == nil {
			t.Fatal("no answer")
		}
		return bytes.Contains(resp, keys)
	}
	app, sites := config.App{ID: "browser"}, []string{"**.example", "!plain.example"}
	set := func(c everywhere, policies map[int]config.Intercept) {
		t.Helper()
		if err := m.Configure(c.with(policies)); err != nil {
			t.Fatal(err)
		}
	}
	set(everywhere{On: true, Sites: sites}, nil)
	if !hides(app, "video.example") {
		t.Fatal("changed without the setting")
	}
	set(everywhere{On: true, Sites: sites, OpenECH: true}, nil)
	if hides(app, "video.example") {
		t.Fatal("still hidden from Snake")
	}
	if !hides(app, "plain.example") {
		t.Fatal("a site that is not opened lost its ECH")
	}
	if !hides(config.App{Device: "phone"}, "video.example") {
		t.Fatal("changed for a device that this computer serves")
	}
	r.e.SetPause(Pause{On: true, Until: time.Now().Add(time.Hour)})
	if !hides(app, "video.example") {
		t.Fatal("changed during a pause")
	}
	r.e.SetPause(Pause{})
	set(everywhere{Sites: sites, OpenECH: true}, nil)
	if !hides(app, "video.example") {
		t.Fatal("changed while off")
	}
	// The list of the policy that takes the site.
	set(everywhere{On: true, OpenECH: true}, map[int]config.Intercept{1: {Lines: []string{"video.example"}}})
	if hides(app, "video.example") || !hides(app, "plain.example") {
		t.Fatal("not by the policy's own list")
	}

	// A program that got such an answer, and whose connection a policy without
	// the site takes: it is closed, over QUIC too, and the next answer is whole.
	set(everywhere{On: true, OpenECH: true}, map[int]config.Intercept{7: {Lines: []string{"video.example"}}})
	video := netip.MustParseAddrPort("203.0.113.1:443")
	if !r.e.intercepts(app, 1, video) {
		t.Fatal("not read")
	}
	for _, ech := range []bool{false, true} { // whether it can hide names at all
		far, near := net.Pipe()
		up, site := net.Pipe()
		go func() {
			conf := &tls.Config{ServerName: "video.example"}
			if ech { // the outer hello says the name, as one with a made-up extension
				conf.MinVersion = tls.VersionTLS13
				conf.EncryptedClientHelloConfigList = bytes.Replace(keys, []byte("front"), []byte("video"), 1)
			}
			tls.Client(far, conf).Handshake()
		}()
		// The address came from the lookup of another name: the record's target.
		_, out, done := r.e.intercept(decide.Flow{App: app}, route{v: decide.Verdict{Policy: 1}}, []string{"svc.example"}, video, near, up, 0, nil, nil)
		if done != ech || !ech && out != up {
			t.Fatalf("with ECH %v: closed %v", ech, done)
		}
		far.Close()
		site.Close()
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go b.Write(quicDatagram(t, "quic_ech_nameless.txt"))
	if _, no := r.e.refusesQUIC(app, 1, []string{"video.example"}, video, a); !no {
		t.Fatal("goes through over QUIC")
	}
	set(everywhere{On: true, Sites: sites, OpenECH: true}, nil)
	if !hides(app, "video.example") {
		t.Fatal("the next answer is not whole")
	}

	// The lines of the policy for what no policy takes.
	c := config.Default()
	c.Policies = []config.Policy{{ID: 2, Name: "Rest", Enabled: true, MITM: []string{"plain.example"}}}
	r.e.Set(decide.New(c, nil), nil)
	set(everywhere{On: true, OpenECH: true}, map[int]config.Intercept{2: {Lines: []string{"plain.example"}}})
	if hides(app, "plain.example") {
		t.Fatal("a site that no policy takes is still hidden")
	}
	if !hides(app, "video.example") {
		t.Fatal("a site that no line names lost its ECH")
	}
}

// echKeys are a site's key and its ECHConfigList.
func echKeys(t *testing.T, public string) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := append([]byte{1, 0, 0x20, 0, 32}, key.PublicKey().Bytes()...)
	c = append(c, 0, 4, 0, 1, 0, 1, 32, byte(len(public)))
	c = append(append(c, public...), 0, 0)
	c = append([]byte{0xfe, 0x0d, 0, byte(len(c))}, c...)
	return tls.EncryptedClientHelloKey{Config: c, PrivateKey: key.Bytes(), SendAsRetry: true}, append([]byte{0, byte(len(c))}, c...)
}

// A program that hides the site's name by itself, with keys that nobody saw
// it look up: the listed site is intercepted, over the connection's own way,
// and QUIC refused. Any other site stays the program's.
func TestOpensHiddenNames(t *testing.T) {
	r, m := mitmRig(t, "video.example")
	key, list := echKeys(t, "carrier.example")
	r.w.keys = []tls.EncryptedClientHelloKey{key}
	if err := m.Configure(everywhere{On: true, Sites: []string{"video.example"}, OpenECH: true}.with(nil)); err != nil {
		t.Fatal(err)
	}
	app, dst := config.App{Path: "/browser"}, netip.MustParseAddrPort("203.0.113.9:443")
	took := 1 // the policy that the way was chosen by
	visit := func(name string, list []byte) (ours bool, retry []byte) {
		t.Helper()
		far, near := net.Pipe()
		defer far.Close()
		since := newest(r.e)
		seq := r.e.record(Record{Dst: dst.String()})
		go func() {
			in, out, done := r.e.intercept(decide.Flow{App: app}, route{v: decide.Verdict{Policy: took}}, nil, dst, near, r.w.secure("tokyo"), seq, nil, func(context.Context) (net.Conn, error) { return r.w.secure("tokyo"), nil })
			if !done {
				relay(in, out, time.Second)
			}
		}()
		far.SetDeadline(time.Now().Add(5 * time.Second))
		c := tls.Client(far, &tls.Config{ServerName: name, InsecureSkipVerify: true, EncryptedClientHelloConfigList: list,
			EncryptedClientHelloRejectionVerify: func(tls.ConnectionState) error { return nil }})
		err := c.Handshake()
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) {
			return false, rej.RetryConfigList
		}
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "hello")
		b, _ := io.ReadAll(c)
		if string(b) != "tokyo" {
			t.Fatalf("%q", b)
		}
		ours = strings.HasPrefix(c.ConnectionState().PeerCertificates[0].Issuer.CommonName, "Snake CA")
		if rec := last(t, r.e, since, dst.String()); rec.Intercepted != ours {
			t.Fatalf("%+v", rec)
		}
		return ours, nil
	}
	quic := func() bool { return r.e.opensHidden(app) && m.HiddenQUIC(app, 1, "carrier.example") }
	// Not known as one that accepts the certificate, it is left alone.
	if ours, retry := visit("video.example", list); ours || retry != nil || quic() {
		t.Fatal("not left alone")
	}
	if ours, _ := visit("video.example", nil); !ours {
		t.Fatal("not intercepted with its name in clear")
	}
	_, own := visit("video.example", list)
	if own == nil || bytes.Equal(own, list) {
		t.Fatal("no key of Snake's")
	}
	if ours, _ := visit("video.example", own); !ours {
		t.Fatal("a listed site is not intercepted")
	}
	if ours, _ := visit("plain.example", own); ours {
		t.Fatal("a site is intercepted that is not listed")
	}
	if !quic() {
		t.Fatal("QUIC goes through")
	}

	// A line that answers for the carrier itself does not answer a connection
	// that may be for a name behind it. Asked in clear, it does.
	if err := m.Configure(everywhere{On: true, Sites: []string{"video.example", "fake:carrier.example;body:x"}, OpenECH: true}.with(nil)); err != nil {
		t.Fatal(err)
	}
	r.e.names.add(dst.Addr(), []string{"carrier.example"}, time.Hour)
	for name, list := range map[string][]byte{"video.example": own, "carrier.example": nil} {
		far, near := net.Pipe()
		c := tls.Client(far, &tls.Config{ServerName: name, InsecureSkipVerify: true, EncryptedClientHelloConfigList: list})
		go c.Handshake()
		answers := make(chan bool, 1)
		go func() {
			_, done := r.e.fake(app, took, nil, dst, Record{Dst: dst.String()}, true, func() (net.Conn, error) { return near, nil })
			answers <- done
		}()
		if list == nil {
			c.Handshake()
			c.Close()
		}
		if <-answers != (list == nil) {
			t.Errorf("%s: wrongly answered or not", name)
		}
		far.Close()
	}

	// The way was chosen for the carrier, which no policy takes. What counts
	// are the lines of the policy that takes the site.
	took = 2
	set := func(video, rest config.Policy) {
		t.Helper()
		conf := config.Default()
		conf.Tunnels = []config.Tunnel{{ID: "tokyo", Name: "Tokyo", Enabled: true}}
		video.ID, video.Name, video.Tunnels = 1, "Video", []string{"tokyo"}
		rest.ID, rest.Name, rest.Enabled = 2, "Rest", true
		conf.Policies = []config.Policy{video, rest}
		r.e.Set(decide.New(conf, nil), nil)
		if err := m.Configure(everywhere{On: true, OpenECH: true}.with(conf.Intercepts())); err != nil {
			t.Fatal(err)
		}
	}
	site, alias := []string{"video.example"}, []string{"cdn.example"}
	for name, c := range map[string]struct {
		video, rest config.Policy
		ours        bool
	}{
		"its policy leaves it out":   {config.Policy{Domains: site, MITM: []string{"!video.example"}}, config.Policy{MITM: []string{"*"}}, false},
		"left out, taken by alias":   {config.Policy{Domains: alias, MITM: []string{"!video.example"}}, config.Policy{MITM: []string{"*"}}, false},
		"its policy opens nothing":   {config.Policy{Domains: site}, config.Policy{MITM: []string{"*"}}, false},
		"only its policy opens any":  {config.Policy{Domains: site, MITM: site}, config.Policy{}, true},
		"only it does, by its alias": {config.Policy{Domains: alias, MITM: site}, config.Policy{}, true},
	} {
		c.video.Enabled = true
		set(c.video, c.rest)
		r.e.names.renewAlias([]string{"video.example", "cdn.example"})
		if !r.e.intercepts(app, took, dst) {
			t.Fatalf("%s: not read", name)
		}
		if ours, _ := visit("video.example", own); ours != c.ours {
			t.Errorf("%s: intercepted %v", name, ours)
		}
	}
	// Lists that count for none of the app's connections change nothing.
	for name, video := range map[string]config.Policy{
		"off":         {Domains: site, MITM: site},
		"another app": {Enabled: true, Apps: []string{"/other"}, MITM: site},
	} {
		if set(video, config.Policy{}); quic() || r.e.intercepts(app, took, dst) {
			t.Errorf("%s: touched for nothing", name)
		}
	}
	// Nothing is opened anywhere: apps are left alone.
	if err := m.Configure(everywhere{On: true, OpenECH: true}.with(nil)); err != nil {
		t.Fatal(err)
	}
	if quic() || m.OpensHidden(app) {
		t.Error("touched for nothing")
	}
}

// everywhere are settings whose lines and rules count for the connections of
// every policy of a test, and for those that none takes.
type everywhere struct {
	On, ECHOnly, ECHAsSent, OpenECH, BlockRefused bool
	KeepBodies                                    int64
	Sites                                         []string
}

// with are the settings and what the policies say; own: what some say besides.
func (e everywhere) with(own map[int]config.Intercept) (config.MITM, map[int]config.Intercept) {
	policies := map[int]config.Intercept{}
	maps.Copy(policies, own)
	for id := range 5 {
		policies[id] = config.Intercept{Lines: sitelist.Everywhere(slices.Concat(e.Sites, own[id].Lines)), Content: own[id].Content}
	}
	return config.MITM{On: e.On, ECHOnly: e.ECHOnly, ECHAsSent: e.ECHAsSent, OpenECH: e.OpenECH, BlockRefused: e.BlockRefused, KeepBodies: e.KeepBodies}, policies
}

// A request is there with its connection though nobody looked when it was made.
func TestInterceptedRequestsUnseen(t *testing.T) {
	r, m := mitmRig(t)
	m.Hub.KeepUnseen(true)
	r.lookup(t, "video.example")
	since := newest(r.e)
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	s := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	io.WriteString(s, "GET /watch HTTP/1.1\r\nHost: video.example\r\nConnection: close\r\n\r\n")
	if b, err := io.ReadAll(s); err != nil || !strings.HasSuffix(string(b), "tokyo") {
		t.Fatalf("%q, %v", b, err)
	}
	rec, l := last(t, r.e, since, secure), m.Hub.After(0)
	if len(l.Events) != 1 || l.Events[0].Path != "/watch" || l.Events[0].Status != 200 || l.Events[0].Conn != rec.Conn || rec.Conn == 0 || l.Content {
		t.Fatalf("%+v, record %+v", l, rec)
	}
}
