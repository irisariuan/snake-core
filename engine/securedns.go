package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/config"
)

// Encrypted lookups: a policy's own DNS server may be asked over TLS or
// HTTPS (config.Leak.DNSProtocol), so that not even the tunnel's server
// reads or changes them. A new encrypted connection takes several round
// trips through the tunnel, so one is kept for the next lookups.

const (
	// secureIdle is how long an unused connection is kept.
	secureIdle = 30 * time.Second
	// secureQuiet is how long a kept connection may be silent on a
	// lookup before it is taken for dead (the network changed, say) and
	// the lookup goes over a new one.
	secureQuiet = 1500 * time.Millisecond
	secureWait  = 5 * time.Second
)

// secureKey is one server as one tunnel reaches it.
type secureKey struct {
	tun Tunnel
	to  config.Resolver
}

// secureDNS holds the connections to encrypted DNS servers.
type secureDNS struct {
	mu      sync.Mutex
	clients map[secureKey]*secureClient
	roots   *x509.CertPool // tests; nil: the system's
	quiet   time.Duration  // tests; 0: secureQuiet
}

// keep closes the connections through tunnels that are gone.
func (s *secureDNS) keep(tunnels map[string]Tunnel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.clients) == 0 {
		return
	}
	run := map[Tunnel]bool{}
	for _, t := range tunnels {
		run[t] = true
	}
	for k, c := range s.clients {
		if !run[k.tun] {
			delete(s.clients, k)
			c.closeUpTo(math.MaxUint64)
		}
	}
}

func (s *secureDNS) client(tun Tunnel, to config.Resolver) *secureClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := secureKey{tun, to}
	if c := s.clients[k]; c != nil {
		return c
	}
	// Servers no policy names any more: their connections are closed by
	// now, or close by themselves.
	for k, c := range s.clients {
		if c.unused() {
			delete(s.clients, k)
		}
	}
	quiet := s.quiet
	if quiet == 0 {
		quiet = secureQuiet
	}
	c := &secureClient{tun: tun, to: to, quiet: quiet, conns: map[*heardConn]bool{}, used: time.Now(),
		tls: &tls.Config{ServerName: to.Name, RootCAs: s.roots, MinVersion: tls.VersionTLS12}}
	if to.Over == config.DNSOverHTTPS {
		c.ask = newDoH(c).ask
	} else {
		c.ask = (&dot{c: c, dialing: make(chan struct{}, 1)}).ask
	}
	if s.clients == nil {
		s.clients = map[secureKey]*secureClient{}
	}
	s.clients[k] = c
	return c
}

// secureClient asks one encrypted DNS server through one tunnel.
type secureClient struct {
	tun   Tunnel
	to    config.Resolver
	tls   *tls.Config
	quiet time.Duration
	ask   func(ctx context.Context, q []byte) ([]byte, error)

	mu     sync.Mutex
	conns  map[*heardConn]bool
	opened uint64 // connections so far
	used   time.Time
	// heard counts what the server sent. What came first is told by
	// numbers, not by the time: a lookup can begin and the last one end
	// within one tick of a coarse clock (Windows).
	heard atomic.Uint64
}

// heardConn is a connection that notes when it brought something.
type heardConn struct {
	net.Conn
	c      *secureClient
	number uint64
}

func (h *heardConn) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	if n > 0 {
		h.c.heard.Add(1)
	}
	return n, err
}

func (h *heardConn) Close() error {
	h.c.mu.Lock()
	delete(h.c.conns, h)
	h.c.mu.Unlock()
	return h.Conn.Close()
}

// dial connects to the server's address: its name is only compared with
// the certificate, never looked up.
func (c *secureClient) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, secureWait)
	defer cancel()
	n, err := c.tun.DialContext(ctx, "tcp", c.to.AddrPort().String())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotReached, err)
	}
	h := &heardConn{Conn: n, c: c}
	c.mu.Lock()
	c.opened++
	h.number = c.opened
	c.conns[h] = true
	c.mu.Unlock()
	return h, nil
}

// closeUpTo closes the first n connections.
func (c *secureClient) closeUpTo(n uint64) {
	c.mu.Lock()
	var old []*heardConn
	for h := range c.conns {
		if h.number <= n {
			old = append(old, h)
		}
	}
	c.mu.Unlock()
	for _, h := range old {
		h.Close()
	}
}

func (c *secureClient) unused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns) == 0 && time.Since(c.used) > 2*secureWait
}

var (
	// errNotReached: no connection to the server through the tunnel.
	errNotReached = errors.New("not reached")
	// errRefused: the server answered, but not with an answer.
	errRefused = errors.New("the encrypted DNS server refused the lookup")
	// errNoWay: the tunnel is up, but not for the server's address.
	errNoWay = errors.New("the tunnel does not lead to the encrypted DNS server")
)

// exchange asks q and returns the answer.
func (c *secureClient) exchange(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, errRefused
	}
	ctx, cancel := context.WithTimeout(ctx, secureWait)
	defer cancel()
	c.mu.Lock()
	c.used = time.Now()
	opened := c.opened
	c.mu.Unlock()
	heard := c.heard.Load()
	dead := time.AfterFunc(c.quiet, func() {
		if c.heard.Load() == heard {
			c.closeUpTo(opened)
		}
	})
	resp, err := c.ask(ctx, q)
	dead.Stop()
	if err == nil || ctx.Err() != nil || works(err) || errors.Is(err, errNotReached) {
		return resp, err
	}
	// The connection ended under the lookup: it was dead, or the server
	// closed it just now.
	return c.ask(ctx, q)
}

// works reports whether err is of a server that was reached, so that the
// tunnel is not to blame.
func works(err error) bool {
	var cert *tls.CertificateVerificationError
	return errors.Is(err, errRefused) || errors.As(err, &cert)
}

// secureError is what the activity says of a lookup that failed.
func secureError(err error) string {
	switch {
	case errors.Is(err, errRefused), errors.Is(err, errNoWay):
		return err.Error()
	case works(err):
		return "the encrypted DNS server's certificate is not valid for its name"
	}
	return "the encrypted DNS server did not answer"
}

// dot is DNS over TLS (RFC 7858): one connection carries every lookup,
// and the answers come in any order (RFC 7766, 6.2.1.1).
type dot struct {
	c       *secureClient
	dialing chan struct{} // held while connecting
	mu      sync.Mutex
	conn    *dotConn
}

func (d *dot) current() *dotConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil && d.conn.closed() {
		d.conn = nil
	}
	return d.conn
}

func (d *dot) connect(ctx context.Context) (*dotConn, error) {
	if c := d.current(); c != nil {
		return c, nil
	}
	select {
	case d.dialing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-d.dialing }()
	if c := d.current(); c != nil {
		return c, nil // another lookup connected meanwhile
	}
	n, err := d.c.dial(ctx)
	if err != nil {
		return nil, err
	}
	t := tls.Client(n, d.c.tls)
	if err := t.HandshakeContext(ctx); err != nil {
		n.Close()
		return nil, err
	}
	c := &dotConn{c: t, raw: n, wait: map[uint16]chan []byte{}, done: make(chan struct{})}
	c.idle = time.AfterFunc(secureIdle, c.closeIdle)
	go c.read()
	d.mu.Lock()
	d.conn = c
	d.mu.Unlock()
	return c, nil
}

func (d *dot) ask(ctx context.Context, q []byte) ([]byte, error) {
	c, err := d.connect(ctx)
	if err != nil {
		return nil, err
	}
	return c.ask(ctx, q)
}

type dotConn struct {
	c    *tls.Conn
	raw  net.Conn
	idle *time.Timer
	wmu  sync.Mutex // one message at a time

	mu   sync.Mutex
	wait map[uint16]chan []byte // lookups on their way, by the id sent
	next uint16
	shut bool
	done chan struct{} // closed with shut
}

func (c *dotConn) closed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shut
}

func (c *dotConn) close() {
	c.mu.Lock()
	was := c.shut
	c.shut = true
	c.mu.Unlock()
	if !was {
		close(c.done)
		c.idle.Stop()
		// Not the TLS connection's Close, which may wait to say goodbye.
		c.raw.Close()
	}
}

func (c *dotConn) closeIdle() {
	c.mu.Lock()
	busy := len(c.wait) > 0
	c.mu.Unlock()
	if !busy {
		c.close()
	}
}

func (c *dotConn) read() {
	defer c.close()
	for {
		var n [2]byte
		if _, err := io.ReadFull(c.c, n[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(c.c, b); err != nil || len(b) < 12 {
			return
		}
		id := binary.BigEndian.Uint16(b)
		c.mu.Lock()
		got := c.wait[id]
		delete(c.wait, id)
		c.mu.Unlock()
		if got != nil {
			got <- b
		}
	}
}

func (c *dotConn) ask(ctx context.Context, q []byte) ([]byte, error) {
	got := make(chan []byte, 1)
	c.mu.Lock()
	// Programs choose their ids themselves, so two may have the same.
	id := c.next
	for c.wait[id] != nil {
		id++
	}
	c.next = id + 1
	c.wait[id] = got
	c.idle.Reset(secureIdle)
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.wait, id)
		c.mu.Unlock()
	}()
	m := binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q)))
	m = binary.BigEndian.AppendUint16(m, id)
	m = append(m, q[2:]...)
	c.wmu.Lock()
	c.c.SetWriteDeadline(time.Now().Add(secureWait))
	_, err := c.c.Write(m)
	c.wmu.Unlock()
	if err != nil {
		c.close()
		return nil, err
	}
	select {
	case b := <-got:
		copy(b, q[:2])
		return b, nil
	case <-c.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// doh is DNS over HTTPS (RFC 8484).
type doh struct {
	url string
	hc  *http.Client
}

func newDoH(c *secureClient) *doh {
	host := c.to.Name
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	return &doh{url: "https://" + host + c.to.Path, hc: &http.Client{
		// Another address would be looked up and asked elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:       nil, // the tunnel is the way
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) },
			// HTTP/2 carries all lookups over one connection.
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     c.tls,
			TLSHandshakeTimeout: secureWait,
			MaxConnsPerHost:     2,
			IdleConnTimeout:     secureIdle,
		},
	}}
}

func (d *doh) ask(ctx context.Context, q []byte) ([]byte, error) {
	body := bytes.Clone(q)
	body[0], body[1] = 0, 0 // RFC 8484, 4.1: for caches
	req, err := http.NewRequestWithContext(ctx, "POST", d.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "") // says nothing about this program
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); resp.StatusCode != http.StatusOK || kind != "application/dns-message" || len(b) < 12 {
		return nil, errRefused
	}
	copy(b, q[:2])
	return b, nil
}

// fitDatagram returns an answer as a program that asked over UDP takes
// it: one longer than the program said it can take (RFC 6891; 512 bytes
// when it did not say) becomes an empty one that has it ask over TCP. An
// encrypted server does not know that the program asked over UDP.
func fitDatagram(resp, q []byte) []byte {
	const plain = 512
	if len(resp) <= plain {
		return resp
	}
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return resp
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return resp
	}
	if p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			h, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if h.Type == dnsmessage.TypeOPT && len(resp) <= int(h.Class) {
				return resp
			}
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	h, err := p.Start(resp)
	if err != nil {
		return resp
	}
	h.Truncated = true
	b, err := (&dnsmessage.Message{Header: h, Questions: qs}).Pack()
	if err != nil {
		return resp
	}
	return b
}
