package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/securedns"
)

// secureServer is an encrypted DNS server for "dns.example".
type secureServer struct {
	w     *world
	roots *x509.CertPool
	tls   *tls.Config
	hts   *httptest.Server
	dotLn net.Listener

	conns atomic.Int32
	proto atomic.Value  // of the last HTTP request
	dead  atomic.Bool   // connections open now bring nothing any more
	long  atomic.Int32  // bytes to add to each answer
	bad   atomic.Bool   // HTTP: an error page
	mute  atomic.Bool   // nobody answers the dial
	hold  chan struct{} // first lookup "slow.example" waits for it
}

func newSecureServer(t *testing.T, w *world) *secureServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: []string{"dns.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	s := &secureServer{w: w, roots: x509.NewCertPool(), hold: make(chan struct{}),
		tls: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	s.roots.AddCert(cert)
	s.hts = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.proto.Store(r.Proto)
		b, _ := io.ReadAll(r.Body)
		if s.bad.Load() || r.URL.Path != "/dns-query" || r.Host != "dns.example" || len(b) < 2 || b[0]|b[1] != 0 {
			http.Error(rw, "no", http.StatusBadRequest)
			return
		}
		rw.Header().Set("Content-Type", "application/dns-message")
		rw.Write(s.answer(b))
	}))
	s.hts.TLS = s.tls.Clone()
	s.hts.EnableHTTP2 = true
	s.hts.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.hts.StartTLS()
	t.Cleanup(s.hts.Close)
	if s.dotLn, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.dotLn.Close() })
	go func() {
		for {
			c, err := s.dotLn.Accept()
			if err != nil {
				return
			}
			go s.dot(c)
		}
	}()
	return s
}

func (s *secureServer) answer(q []byte) []byte {
	b := s.w.answer("secure", q)
	if n := s.long.Load(); n > 0 {
		var m dnsmessage.Message
		if m.Unpack(b) == nil {
			for ; n > 0; n -= 200 {
				m.Additionals = append(m.Additionals, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("pad."), Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}}})
			}
			b, _ = m.Pack()
		}
	}
	return b
}

// dot serves DNS over TLS on c, answers out of order.
func (s *secureServer) dot(c net.Conn) {
	t := tls.Server(c, s.tls)
	defer t.Close()
	var mu sync.Mutex
	for {
		var n [2]byte
		if _, err := io.ReadFull(t, n[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(t, q); err != nil {
			return
		}
		go func() {
			if name, _ := question(q); name == "slow.example" {
				<-s.hold
			}
			b := s.answer(q)
			mu.Lock()
			defer mu.Unlock()
			t.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
		}()
	}
}

// secureTunnel leads to s at 9.9.9.9 and 192.0.2.53.
type secureTunnel struct {
	*fakeTunnel
	s *secureServer
}

func (t *secureTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := t.fakeTunnel.DialContext(ctx, "tcp", "192.0.2.1:80") // down: as the others
	if err != nil {
		return nil, err
	}
	c.Close()
	to := netip.MustParseAddrPort(address)
	if network != "tcp" || to.Port() != 853 && to.Port() != 443 || to.Addr().String() != "192.0.2.53" {
		return t.fakeTunnel.DialContext(ctx, network, address)
	}
	t.w.mu.Lock()
	t.w.askedAt = append(t.w.askedAt, t.id+" "+address)
	t.w.mu.Unlock()
	t.s.conns.Add(1)
	if t.s.mute.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ln := t.s.hts.Listener
	if to.Port() == 853 {
		ln = t.s.dotLn
	}
	far, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	return &dyingConn{Conn: far, s: t.s}, nil
}

// dyingConn brings nothing any more once the server was dead during its
// life, as a connection whose network is gone.
type dyingConn struct {
	net.Conn
	s    *secureServer
	died atomic.Bool
}

func (c *dyingConn) Write(b []byte) (int, error) {
	if c.s.dead.Load() {
		c.died.Store(true)
	}
	if c.died.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func secureRig(t *testing.T, leak config.Leak, kill bool) (*rig, *secureServer) {
	t.Helper()
	r := newRig(t, nil)
	s := newSecureServer(t, r.w)
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, KillSwitch: &kill, Leak: leak}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.secure.roots, r.e.secure.quiet = s.roots, 100*time.Millisecond
	r.e.Set(decide.New(c, nil), map[string]Tunnel{"tokyo": &secureTunnel{&fakeTunnel{w: r.w, id: "tokyo"}, s}})
	return r, s
}

func TestEncryptedLookups(t *testing.T) {
	for _, over := range []string{config.DNSOverTLS, config.DNSOverHTTPS} {
		t.Run(over, func(t *testing.T) {
			r, s := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: over, DNSTLSName: "dns.example"}, false)
			since := newest(r.e)
			if got := r.lookup(t, "plain.example"); !slices.Equal(got, []string{"198.51.100.20"}) {
				t.Errorf("got %v", got)
			}
			if rec := last(t, r.e, since, "plain.example"); rec.Via != "tokyo" || rec.Error != "" || rec.Resolver.Port() == 53 {
				t.Errorf("record: %+v", rec)
			}
			for range 3 {
				r.lookup(t, "video.example")
			}
			if n := s.conns.Load(); n > 2 || over == config.DNSOverTLS && n != 1 {
				t.Errorf("%d connections", n)
			}
			if over == config.DNSOverHTTPS && s.proto.Load() != "HTTP/2.0" {
				t.Errorf("over %v", s.proto.Load())
			}

			// The network changed: the connection is dead without a word.
			before := s.conns.Load()
			s.dead.Store(true)
			time.AfterFunc(50*time.Millisecond, func() { s.dead.Store(false) })
			if got := r.lookup(t, "ads.example"); !slices.Equal(got, []string{"198.51.100.66"}) {
				t.Errorf("after the network changed: %v", got)
			}
			if s.conns.Load() == before {
				t.Error("no new connection")
			}

			// Never without encryption, and nothing past the tunnel.
			r.w.mu.Lock()
			for _, a := range r.w.askedAt {
				if !strings.HasPrefix(a, "tokyo 192.0.2.53:") {
					t.Errorf("asked: %v", a)
				}
			}
			r.w.mu.Unlock()

			c := &r.e.secure
			var old *securedns.Client
			c.mu.Lock()
			for _, old = range c.clients {
			}
			c.mu.Unlock()
			r.e.Set(decide.New(config.Default(), nil), nil)
			if len(c.clients) != 0 {
				t.Error("kept past its tunnel")
			}
			before = s.conns.Load()
			q, _ := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("plain.example."),
				Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
			if _, err := old.Exchange(t.Context(), q); !errors.Is(err, securedns.ErrNotReached) || s.conns.Load() != before {
				t.Errorf("not closed with its tunnel: %v", err)
			}
		})
	}
}

// The answers of one connection come in any order, for programs that
// chose the same id.
func TestEncryptedLookupsShare(t *testing.T) {
	r, s := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: config.DNSOverTLS, DNSTLSName: "dns.example"}, false)
	ask := func(name string) (string, []byte) {
		q, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		resp := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", q)
		if len(resp) < 2 || resp[0] != 0 || resp[1] != 7 {
			t.Errorf("%s: %x", name, resp)
			return "", nil
		}
		got, _ := question(resp)
		return got, resp
	}
	ask("plain.example")
	slow := make(chan string)
	go func() { n, _ := ask("slow.example"); slow <- n }()
	for range 20 {
		if got, _ := ask("plain.example"); got != "plain.example" {
			t.Errorf("got %q", got)
		}
	}
	close(s.hold)
	if got := <-slow; got != "slow.example" {
		t.Errorf("got %q", got)
	}
	if n := s.conns.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// Whatever is wrong with the server, the lookup does not go out
// unencrypted; only when the tunnel itself is down do the policy's rules
// for that decide.
func TestEncryptedLookupFails(t *testing.T) {
	q := func(r *rig) Record {
		b, _ := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("plain.example."),
			Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		_, rec := r.e.answer(t.Context(), config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", b)
		return rec
	}
	r, _ := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: config.DNSOverTLS, DNSTLSName: "other.example"}, false)
	if rec := q(r); rec.Via != "tokyo" || !strings.Contains(rec.Error, "certificate") || len(rec.Answers) != 0 {
		t.Errorf("wrong name: %+v", rec)
	}
	// Somebody behind the exit stops port 853, or the tunnel does not
	// lead there: the tunnel is up, so nothing goes out readable.
	r.w.down["tokyo"] = true
	if rec := q(r); rec.Via != "tokyo" || !strings.Contains(rec.Error, "did not answer") {
		t.Errorf("not reached: %+v", rec)
	}
	if r.e.use["tokyo"].Failed.IsZero() {
		t.Error("the tunnel's check is not hastened")
	}
	tun := r.e.tunnels["tokyo"]
	r.e.SetHealth(map[string]Health{"tokyo": {Of: tun, Dead: true}}, nil)
	if rec := q(r); rec.Via != "direct" || rec.Error != "" {
		t.Errorf("nothing answers through the tunnel, no kill switch: %+v", rec)
	}
	r, _ = secureRig(t, config.Leak{DNSServer: "2001:db8::53", DNSProtocol: config.DNSOverTLS, DNSTLSName: "dns.example"}, false)
	if rec := q(r); rec.Via != "tokyo" || rec.Error != errNoWay.Error() {
		t.Errorf("no way there: %+v", rec)
	}
	// Several at once, and nobody answers the dial.
	for _, over := range []string{config.DNSOverTLS, config.DNSOverHTTPS} {
		r, s := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: over, DNSTLSName: "dns.example"}, false)
		s.mute.Store(true)
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if rec := q(r); rec.Via != "tokyo" || rec.Error == "" {
					t.Errorf("no answer to the dial: %+v", rec)
				}
			})
		}
		wg.Wait()
		if r.e.use["tokyo"].Failed.IsZero() {
			t.Error("the tunnel's check is not hastened")
		}
	}
	r, s := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: config.DNSOverHTTPS, DNSTLSName: "dns.example"}, true)
	s.bad.Store(true)
	if rec := q(r); rec.Via != "tokyo" || rec.Error != securedns.ErrRefused.Error() {
		t.Errorf("an error page: %+v", rec)
	}
	r.w.down["tokyo"] = true
	if rec := q(r); rec.Error == "" {
		t.Errorf("tunnel down, kill switch: %+v", rec)
	}
	for _, a := range r.w.asked {
		if strings.HasPrefix(a, "direct") {
			t.Errorf("asked: %v", a)
		}
	}
}

// A long answer reaches a program that asks over UDP: it asks again over
// TCP.
func TestEncryptedLongAnswer(t *testing.T) {
	r, s := secureRig(t, config.Leak{DNSServer: "192.0.2.53", DNSProtocol: config.DNSOverTLS, DNSTLSName: "dns.example"}, false)
	s.long.Store(5000)
	if got := r.lookup(t, "plain.example"); !slices.Equal(got, []string{"198.51.100.20"}) {
		t.Errorf("got %v", got)
	}
	if n := len(r.w.asked); n < 2 {
		t.Errorf("asked %d times", n)
	}

	opt := func(size uint16) []byte {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 3}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		if size > 0 {
			m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(size)}, Body: &dnsmessage.OPTResource{}}}
		}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	resp := append(opt(0), make([]byte, 1000)...)
	resp[2] |= 0x80
	if b := securedns.FitDatagram(resp, opt(1232)); len(b) != len(resp) {
		t.Error("cut though it fits")
	}
	for _, size := range []uint16{0, 600} {
		var p dnsmessage.Parser
		if h, err := p.Start(securedns.FitDatagram(resp, opt(size))); err != nil || !h.Truncated || !h.Response || h.ID != 3 {
			t.Errorf("%d: %+v %v", size, h, err)
		}
	}
}

func TestSecureErrorTexts(t *testing.T) {
	if s := secureError(errors.New("x")); !strings.Contains(s, "did not answer") {
		t.Error(s)
	}
}
