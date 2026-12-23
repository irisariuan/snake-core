// Package securedns asks an encrypted DNS server, over TLS (RFC 7858) or
// HTTPS (RFC 8484). A new encrypted connection takes several round trips,
// so one is kept for the next lookups. Where the connections go (through a
// tunnel, say) is up to the dial function.
package securedns

import (
	"bytes"
	"cmp"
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
)

const (
	// Wait is how long a lookup may take.
	Wait = 5 * time.Second
	// idleTime is how long an unused connection is kept.
	idleTime = 30 * time.Second
	// quietTime is how long a kept connection may be silent on a
	// lookup before it is taken for dead (the network changed, say) and
	// the lookup goes over a new one.
	quietTime = 1500 * time.Millisecond
	// httpConns is how many connections HTTPS uses at most.
	httpConns = 2
)

// Server is an encrypted DNS server.
type Server struct {
	// Addr is where it is asked.
	Addr netip.AddrPort
	// Name is the name on its certificate. It is never looked up.
	Name string
	// HTTPS asks over HTTPS, at Path; else over TLS.
	HTTPS bool
	Path  string
}

// Options say how a server is asked.
type Options struct {
	Server Server
	// Dial opens the connections, always to Server.Addr.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Roots are the certificate authorities (nil: the system's).
	Roots *x509.CertPool
	// Idle is how long an unused connection is kept, Quiet how long one
	// may be silent on a lookup before it is taken for dead, Conns how
	// many HTTPS uses at most (HTTP/2 needs one). 0: the default.
	Idle, Quiet time.Duration
	Conns       int
}

// Client asks one encrypted DNS server.
type Client struct {
	o   Options
	tls *tls.Config
	ask func(ctx context.Context, q []byte) ([]byte, error)
	// closing ends with Close.
	closing context.Context
	end     context.CancelFunc

	mu     sync.Mutex
	conns  map[*heardConn]bool
	opened uint64 // connections so far
	used   time.Time
	// heard counts what the server sent. What came first is told by
	// numbers, not by the time: a lookup can begin and the last one end
	// within one tick of a coarse clock (Windows).
	heard atomic.Uint64
}

// New returns a client; it connects at the first lookup.
func New(o Options) *Client {
	o.Idle, o.Quiet, o.Conns = cmp.Or(o.Idle, idleTime), cmp.Or(o.Quiet, quietTime), cmp.Or(o.Conns, httpConns)
	c := &Client{o: o, conns: map[*heardConn]bool{}, used: time.Now(),
		tls: &tls.Config{ServerName: o.Server.Name, RootCAs: o.Roots, MinVersion: tls.VersionTLS12}}
	c.closing, c.end = context.WithCancel(context.Background())
	if o.Server.HTTPS {
		c.ask = newDoH(c).ask
	} else {
		c.ask = (&dot{c: c, dialing: make(chan struct{}, 1)}).ask
	}
	return c
}

// heardConn is a connection that notes when it brought something.
type heardConn struct {
	net.Conn
	c      *Client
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
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	defer context.AfterFunc(c.closing, cancel)()
	if c.closing.Err() != nil {
		return nil, notReached{net.ErrClosed}
	}
	n, err := c.o.Dial(ctx, "tcp", c.o.Server.Addr.String())
	if err != nil {
		return nil, notReached{err}
	}
	h := &heardConn{Conn: n, c: c}
	c.mu.Lock()
	if c.closing.Err() != nil {
		c.mu.Unlock()
		n.Close()
		return nil, notReached{net.ErrClosed}
	}
	c.opened++
	h.number = c.opened
	c.conns[h] = true
	c.mu.Unlock()
	return h, nil
}

// closeUpTo closes the first n connections.
func (c *Client) closeUpTo(n uint64) {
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

// Close ends the connections; lookups on their way fail, and later ones
// too.
func (c *Client) Close() {
	c.mu.Lock() // no connection is added from here on
	c.end()
	c.mu.Unlock()
	c.closeUpTo(math.MaxUint64)
}

// Unused reports whether the client has no connection and was not asked
// for a while.
func (c *Client) Unused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns) == 0 && time.Since(c.used) > 2*Wait
}

var (
	// ErrNotReached: no connection to the server.
	ErrNotReached = errors.New("not reached")
	// ErrRefused: the server answered, but not with an answer.
	ErrRefused = errors.New("the encrypted DNS server refused the lookup")
)

// notReached is ErrNotReached with the dial's own words.
type notReached struct{ err error }

func (e notReached) Error() string        { return e.err.Error() }
func (e notReached) Unwrap() error        { return e.err }
func (e notReached) Is(target error) bool { return target == ErrNotReached }

// Exchange asks q and returns the answer.
func (c *Client) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, ErrRefused
	}
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	c.mu.Lock()
	c.used = time.Now()
	opened := c.opened
	c.mu.Unlock()
	heard := c.heard.Load()
	dead := time.AfterFunc(c.o.Quiet, func() {
		if c.heard.Load() == heard {
			c.closeUpTo(opened)
		}
	})
	resp, err := c.ask(ctx, q)
	dead.Stop()
	if err == nil || ctx.Err() != nil || Works(err) || errors.Is(err, ErrNotReached) {
		return resp, err
	}
	// The connection ended under the lookup: it was dead, or the server
	// closed it just now.
	return c.ask(ctx, q)
}

// Works reports whether err is of a server that was reached, so that the
// way there is not to blame.
func Works(err error) bool {
	var cert *tls.CertificateVerificationError
	return errors.Is(err, ErrRefused) || errors.As(err, &cert)
}

// dot is DNS over TLS (RFC 7858): one connection carries every lookup,
// and the answers come in any order (RFC 7766, 6.2.1.1).
type dot struct {
	c       *Client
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
	c := &dotConn{c: t, raw: n, keep: d.c.o.Idle, wait: map[uint16]chan []byte{}, done: make(chan struct{})}
	c.idle = time.AfterFunc(d.c.o.Idle, c.closeIdle)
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
	keep time.Duration // how long unused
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
	if busy {
		c.idle.Reset(c.keep)
	}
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
	c.idle.Reset(c.keep)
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
	c.c.SetWriteDeadline(time.Now().Add(Wait))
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

func newDoH(c *Client) *doh {
	host := c.o.Server.Name
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	return &doh{url: "https://" + host + c.o.Server.Path, hc: &http.Client{
		// Another address would be looked up and asked elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:       nil, // Dial is the way
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) },
			// HTTP/2 carries all lookups over one connection.
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     c.tls,
			TLSHandshakeTimeout: Wait,
			MaxConnsPerHost:     c.o.Conns,
			IdleConnTimeout:     c.o.Idle,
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
		// net/http quotes an answer it cannot read, however long.
		if !Works(err) && len(err.Error()) > 500 {
			return nil, errors.New("the HTTPS exchange failed")
		}
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK { // not in the server's own words
		return nil, fmt.Errorf("%w (HTTP %d)", ErrRefused, resp.StatusCode)
	}
	if kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); kind != "application/dns-message" || len(b) < 12 {
		return nil, ErrRefused
	}
	copy(b, q[:2])
	return b, nil
}

// FitDatagram returns an answer as a program that asked over UDP takes
// it: one longer than the program said it can take (RFC 6891; 512 bytes
// when it did not say) becomes an empty one that has it ask over TCP. An
// encrypted server does not know that the program asked over UDP.
func FitDatagram(resp, q []byte) []byte {
	const plain = 512
	if len(resp) <= plain {
		return resp
	}
	bare := func() []byte { // the header alone
		b := make([]byte, 12)
		copy(b, resp[:4])
		b[2] |= 0x02 // truncated
		return b
	}
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return bare()
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return bare()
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
		return bare()
	}
	h.Truncated = true
	b, err := (&dnsmessage.Message{Header: h, Questions: qs}).Pack()
	if err != nil {
		return bare()
	}
	return b
}
