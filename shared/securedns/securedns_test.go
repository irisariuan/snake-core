package securedns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// server answers over TLS and HTTPS with the question itself, marked as an
// answer. Its certificate is for example.com.
type server struct {
	*httptest.Server
	roots *x509.CertPool
	dot   net.Listener
	dials atomic.Int32
	hold  chan struct{} // lookups with the first question byte 's' wait for it
	mute  atomic.Bool   // the TLS server reads but does not answer
}

func answer(q []byte) []byte {
	b := bytes.Clone(q)
	b[2] |= 0x80
	return b
}

func newServer(t *testing.T) *server {
	t.Helper()
	s := &server{roots: x509.NewCertPool(), hold: make(chan struct{})}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.Host != "example.com" || q[0]|q[1] != 0 || r.UserAgent() != "" {
			t.Errorf("host %q, id %x, agent %q", r.Host, q[:2], r.UserAgent())
		}
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(answer(q))
		case "/move":
			http.Redirect(w, r, "/ok", http.StatusTemporaryRedirect)
		case "/page":
			w.Write(make([]byte, 100))
		default:
			http.Error(w, "no", http.StatusForbidden)
		}
	}))
	s.EnableHTTP2 = true
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Server.Close)
	s.roots.AddCert(s.Certificate())
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: s.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	s.dot = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	var mu sync.Mutex
	for {
		var n [2]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		if s.mute.Load() {
			continue
		}
		go func() {
			if len(q) > 13 && q[13] == 's' {
				<-s.hold
			}
			mu.Lock()
			defer mu.Unlock()
			c.Write(append(n[:], answer(q)...))
		}()
	}
}

func (s *server) client(t *testing.T, path string, o Options) *Client {
	t.Helper()
	at := s.dot.Addr()
	if path != "" {
		at = s.Listener.Addr()
	}
	if o.Server.Name == "" {
		o.Server.Name = "example.com"
	}
	o.Server.Addr, o.Server.HTTPS, o.Server.Path, o.Roots = netip.MustParseAddrPort(at.String()), path != "", path, s.roots
	o.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		s.dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	c := New(o)
	t.Cleanup(c.Close)
	return c
}

func query(t *testing.T, name string, size int) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	if size > 0 {
		m.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(size)}, Body: &dnsmessage.OPTResource{}}}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Many lookups with one id go over few connections, in any order.
func TestShared(t *testing.T) {
	for _, path := range []string{"", "/ok"} {
		s := newServer(t)
		c := s.client(t, path, Options{})
		slow := make(chan error, 1)
		go func() {
			q := query(t, "slow.example.", 0)
			b, err := c.Exchange(t.Context(), q)
			if err == nil && !bytes.Equal(b, answer(q)) {
				err = errors.New("another answer")
			}
			slow <- err
		}()
		for _, n := range []string{"a.example.", "b.example.", "c.example."} {
			q := query(t, n, 0)
			if b, err := c.Exchange(t.Context(), q); err != nil || !bytes.Equal(b, answer(q)) {
				t.Errorf("%s %s: %x %v", path, n, b, err)
			}
		}
		close(s.hold)
		if err := <-slow; err != nil {
			t.Error(err)
		}
		if n := s.dials.Load(); n > httpConns || path == "" && n != 1 {
			t.Errorf("%q: %d connections", path, n)
		}
	}
}

func TestFailures(t *testing.T) {
	s := newServer(t)
	q := query(t, "a.example.", 0)
	for _, path := range []string{"/no", "/move", "/page"} {
		_, err := s.client(t, path, Options{}).Exchange(t.Context(), q)
		if !errors.Is(err, ErrRefused) || !Works(err) || errors.Is(err, ErrNotReached) {
			t.Errorf("%s: %v", path, err)
		}
		if path == "/no" && !strings.Contains(err.Error(), "403") {
			t.Errorf("the status is not named: %v", err)
		}
	}
	for _, path := range []string{"", "/ok"} {
		if _, err := s.client(t, path, Options{Server: Server{Name: "other.example"}}).Exchange(t.Context(), q); !Works(err) || errors.Is(err, ErrRefused) {
			t.Errorf("wrong name: %v", err)
		}
		c := s.client(t, path, Options{})
		c.o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no way") }
		if _, err := c.Exchange(t.Context(), q); !errors.Is(err, ErrNotReached) || Works(err) || !strings.Contains(err.Error(), "no way") {
			t.Errorf("not reached: %v", err)
		}
		c = s.client(t, path, Options{})
		if _, err := c.Exchange(t.Context(), q); err != nil {
			t.Fatal(err)
		}
		c.Close()
		dials := s.dials.Load()
		if _, err := c.Exchange(t.Context(), q); !errors.Is(err, ErrNotReached) || s.dials.Load() != dials {
			t.Errorf("after Close: %v, %d more connections", err, s.dials.Load()-dials)
		}
		if c.mu.Lock(); len(c.conns) != 0 {
			t.Error("a connection is left after Close")
		}
		c.mu.Unlock()
	}
	if _, err := s.client(t, "", Options{}).Exchange(t.Context(), q[:5]); err == nil {
		t.Error("asked a cut question")
	}
}

// A connection that went silent is replaced, one that was not used is
// closed.
func TestSilentAndIdle(t *testing.T) {
	s := newServer(t)
	q := query(t, "a.example.", 0)
	c := s.client(t, "", Options{Quiet: 50 * time.Millisecond, Idle: 200 * time.Millisecond})
	if _, err := c.Exchange(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	s.mute.Store(true)
	time.AfterFunc(25*time.Millisecond, func() { s.mute.Store(false) })
	if _, err := c.Exchange(t.Context(), q); err != nil || s.dials.Load() != 2 {
		t.Errorf("silent: %v, %d connections", err, s.dials.Load())
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		n := len(c.conns)
		c.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the unused connection stays")
		}
	}
	if c.Unused() {
		t.Error("asked just now")
	}
}

func TestFitDatagram(t *testing.T) {
	q := query(t, "a.example.", 0)
	resp := append(answer(q), make([]byte, 1000)...)
	if b := FitDatagram(resp, query(t, "a.example.", 1232)); len(b) != len(resp) {
		t.Error("cut though it fits")
	}
	for _, size := range []int{0, 100, 600} {
		var p dnsmessage.Parser
		h, err := p.Start(FitDatagram(resp, query(t, "a.example.", size)))
		if qs, _ := p.AllQuestions(); err != nil || !h.Truncated || !h.Response || h.ID != 7 || len(qs) != 1 {
			t.Errorf("%d: %+v %v", size, h, err)
		}
	}
	// What cannot be read still does not go out whole.
	for _, bad := range [][]byte{q[:5], append(bytes.Clone(q[:12]), 63)} {
		if b := FitDatagram(resp, bad); len(b) != 12 || b[2]&0x82 != 0x82 || !bytes.Equal(b[4:], make([]byte, 8)) {
			t.Errorf("%x", b)
		}
	}
	if resp[2]&0x02 != 0 {
		t.Error("the answer itself was changed")
	}
}

// Close does not wait for a connection that is being made.
func TestCloseWhileDialing(t *testing.T) {
	s := newServer(t)
	for _, path := range []string{"", "/ok"} {
		c := s.client(t, path, Options{})
		dialing := make(chan struct{})
		c.o.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(dialing)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		done := make(chan error, 1)
		go func() {
			_, err := c.Exchange(t.Context(), query(t, "a.example.", 0))
			done <- err
		}()
		<-dialing
		c.Close()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotReached) {
				t.Errorf("%q: %v", path, err)
			}
		case <-time.After(Wait / 2):
			t.Errorf("%q: the lookup goes on", path)
		}
	}
}

// A lookup that takes longer than Idle does not leave its connection open.
func TestIdleDuringLookup(t *testing.T) {
	s := newServer(t)
	c := s.client(t, "", Options{Idle: 20 * time.Millisecond})
	time.AfterFunc(100*time.Millisecond, func() { close(s.hold) })
	if _, err := c.Exchange(t.Context(), query(t, "slow.example.", 0)); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		n := len(c.conns)
		c.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the unused connection stays")
		}
	}
}

// What the server sends does not become the error's text.
func TestUnreadableAnswer(t *testing.T) {
	s := newServer(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: s.TLS.Certificates})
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
			go func() {
				defer c.Close()
				c.Read(make([]byte, 4096))
				io.WriteString(c, "HTTP/1.1 "+strings.Repeat("x", 5000)+"\r\n\r\n")
			}()
		}
	}()
	c := s.client(t, "/ok", Options{})
	c.o.Server.Addr = netip.MustParseAddrPort(ln.Addr().String())
	if _, err := c.Exchange(t.Context(), query(t, "a.example.", 0)); err == nil || strings.Contains(err.Error(), "xxx") {
		t.Errorf("%.100v", err)
	}
}
