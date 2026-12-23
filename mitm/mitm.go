// Package mitm intercepts HTTPS on this device (config.MITM): for the
// listed sites it answers an app's TLS connection with a certificate of
// the device's own authority and opens its own TLS connection to the site,
// with Encrypted Client Hello (ECH) where the site offers it, so that the
// site's name does not appear in clear on the way there. It is the
// router's package internal/mitm (snake), for one device.
//
// It only takes a connection when all of this holds:
//   - interception is on and the server name is one of the listed sites,
//   - the site offers ECH, or its name may be sent in clear (not ECHOnly),
//   - Snake's own handshake with the site succeeded, with a certificate
//     valid for the name by the system's roots,
//   - the app has not refused Snake's certificate for this name lately.
//
// In every other case the connection is left untouched and the app does
// its own TLS with the site. The site's certificate is checked against the
// system's roots only: what else an app asks of one (browsers want proof
// that it was logged publicly, and have their own lists of revoked ones) is
// not checked for the connections Snake takes over.
package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/inspect"
)

const (
	handshakeTimeout = 10 * time.Second
	passFor          = 24 * time.Hour
	// A site that Snake cannot vouch for, or that does not answer its
	// hello, is not tried again for each connection; one that could not be
	// reached is sooner.
	badSiteFor = 5 * time.Minute
	noSiteFor  = 30 * time.Second
	// An app that ends the handshake without a word, or completes it and
	// hangs up without sending anything, this many times in a row is taken
	// to refuse the certificate (those that pin one check after the
	// handshake).
	silentStrikes = 3
	silentWithin  = 5 * time.Second
	passMax       = 4096
	// halfOpen is how long nothing may arrive once one side has ended.
	halfOpen = 2 * time.Minute
)

// DefaultMaxConns is how many connections are intercepted at once, unless
// the Proxy says otherwise; further ones pass through untouched.
const DefaultMaxConns = 256

// Proxy intercepts the connections it is given. Its exported fields are
// set before it is used.
type Proxy struct {
	Path     string         // the file of the certificate authority
	MaxConns int            // 0: DefaultMaxConns
	Roots    *x509.CertPool // verify the sites (nil: the system's)

	// Hub keeps what is relayed for the live viewer.
	Hub inspect.Hub

	cfg   atomic.Pointer[config.MITM]
	rules atomic.Pointer[inspect.Set]
	ca    atomic.Pointer[CA]

	ech    echCache
	active atomic.Int64

	setMu sync.Mutex // Configure and NewCA, one at a time
	mu    sync.Mutex
	caErr error
	pass  map[key]pass
	// strikes count silent refusals in a row.
	strikes map[key]int
	open    map[*open]bool
	// talking counts the intercepted connections open now on which the app
	// has sent something: it accepts the certificate.
	talking map[key]int
	lastErr string
	lastAt  time.Time

	intercepted, hidden, noECH, siteErr, busy, passed, refused, quicDropped atomic.Uint64

	now func() time.Time
}

// key is one app's connections to one site.
type key struct{ app, name string }

type pass struct {
	app    config.App
	until  time.Time
	reason string
	// site: it is the site that needs it untouched, not the app that
	// refused, so it is never blocked (config.MITM.BlockRefused).
	site bool
}

// Passed is an app's connections to a site that are left alone (or, with
// config.MITM.BlockRefused, refused).
type Passed struct {
	App     config.App `json:"app"`
	Name    string     `json:"name"`
	Until   time.Time  `json:"until"`
	Reason  string     `json:"reason"`
	Blocked bool       `json:"blocked,omitempty"`
}

// Status is the state and the counters since the start.
type Status struct {
	On bool `json:"on"`
	// CA is the certificate authority, once there is one.
	CA *Info `json:"ca,omitempty"`
	// Problem is why nothing is intercepted though it is on.
	Problem string `json:"problem,omitempty"`
	Active  int64  `json:"active"`
	// Intercepted counts connections; Hidden those of them whose site's
	// name was hidden on the way (ECH).
	Intercepted uint64 `json:"intercepted"`
	Hidden      uint64 `json:"hidden"`
	// Left untouched: NoECH sites cannot hide their name (ECHOnly), SiteErr
	// no connection to the site could be made that Snake can vouch for,
	// Busy too many at once, Passed see List.
	NoECH   uint64 `json:"no_ech"`
	SiteErr uint64 `json:"site_err"`
	Busy    uint64 `json:"busy"`
	Passed  uint64 `json:"passed"`
	// Refused counts connections refused for config.MITM.BlockRefused.
	Refused uint64 `json:"refused"`
	// QUICDropped counts QUIC connections refused so that the app takes
	// TCP, which can be intercepted.
	QUICDropped uint64   `json:"quic_dropped"`
	List        []Passed `json:"list"`
	LastError   string   `json:"last_error,omitempty"`
	LastErrorAt string   `json:"last_error_at,omitempty"`
}

func (m *Proxy) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// Configure sets what to intercept. Turning it on makes the authority the
// first time. An error is in Status too; nothing is intercepted then.
func (m *Proxy) Configure(c config.MITM) error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	c.Domains = slices.Clone(c.Domains)
	var err error
	if m.ca.Load() == nil {
		var ca *CA
		if ca, err = LoadCA(m.Path); errors.Is(err, os.ErrNotExist) {
			if err = nil; c.On {
				ca, err = CreateCA(m.Path, m.clock())
			}
		}
		if ca != nil {
			m.ca.Store(ca)
		}
		m.mu.Lock()
		m.caErr = err
		m.mu.Unlock()
	}
	m.rules.Store(inspect.Compile(c.Rules))
	m.cfg.Store(&c)
	m.mu.Lock()
	open := slices.Collect(maps.Keys(m.open))
	m.mu.Unlock()
	for _, o := range open {
		m.recheck(o)
	}
	if !c.On {
		m.Hub.Stop()
	}
	if !c.On {
		return nil
	}
	return err
}

// CA returns the authority (nil: there is none).
func (m *Proxy) CA() *CA { return m.ca.Load() }

// NewCA replaces the authority. The device has to trust the new one; the
// old one is no longer used.
func (m *Proxy) NewCA() (*CA, error) {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	ca, err := CreateCA(m.Path, m.clock())
	if err != nil {
		return nil, err
	}
	m.ca.Store(ca)
	m.mu.Lock()
	m.caErr = nil
	m.mu.Unlock()
	m.Forget()
	return ca, nil
}

// Forget has the apps that refused the certificate asked again.
func (m *Proxy) Forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pass, m.strikes = nil, nil
}

// fail keeps what went wrong last, for Status. It names a site, so it does
// not go to the log.
func (m *Proxy) fail(f string, a ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastErr, m.lastAt = fmt.Sprintf(f, a...), m.clock()
}

func keyOf(app config.App, name string) key {
	return key{app.Device + "\x00" + app.ID + "\x00" + app.Path, name}
}

// On reports whether any connection may be intercepted now.
func (m *Proxy) On() bool {
	c, ca := m.cfg.Load(), m.ca.Load()
	return c != nil && c.On && len(c.Domains) > 0 && ca != nil && ca.Usable() == nil
}

// Wants reports whether a connection of app to a site is to be given to
// Intercept.
func (m *Proxy) Wants(app config.App, name string) bool {
	if name == "" || !m.On() {
		return false
	}
	c := m.cfg.Load()
	if !c.Covers(name) {
		return false
	}
	p, ok := m.passes(keyOf(app, name))
	if ok && (p.site || !c.BlockRefused) {
		m.passed.Add(1)
		return false
	}
	// To be blocked: Intercept does it, and QUIC is no way around.
	return true
}

func (m *Proxy) passes(k key) (pass, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pass[k]
	if ok && !m.clock().Before(p.until) {
		delete(m.pass, k)
		ok = false
	}
	return p, ok
}

// DropsQUIC reports whether a QUIC connection of app to a site is to be
// refused, so that the app takes TCP.
func (m *Proxy) DropsQUIC(ctx context.Context, app config.App, name string, ask Ask) bool {
	if !m.Wants(app, name) {
		return false
	}
	if c := m.cfg.Load(); c.ECHOnly && m.echOf(ctx, ask, name) == nil {
		return false // it will not be intercepted
	}
	m.quicDropped.Add(1)
	return true
}

// echOf returns the site's ECHConfigList (nil: it has none).
func (m *Proxy) echOf(ctx context.Context, ask Ask, name string) []byte {
	now := m.clock()
	if e, ok := m.ech.get(name, now); ok {
		return e.cfg
	}
	if ask == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, echLookupTimeout)
	defer cancel()
	cfg, ttl, err := lookupECH(ctx, ask, name)
	if err != nil {
		m.fail("%s: looking up whether its name can be hidden: %v", name, err)
		ttl = 30 * time.Second // not for every connection
	}
	m.ech.put(name, cfg, ttl, now)
	return cfg
}

// Request is one connection that Wants took.
type Request struct {
	App  config.App
	Name string   // the server name in its ClientHello
	ALPN []string // the protocols in it
	// Client is the app's connection, from the ClientHello on.
	Client net.Conn
	// Up is a connection to the site, with nothing sent on it yet, and
	// Redial opens another one the same way.
	Up     net.Conn
	Redial func(ctx context.Context) (net.Conn, error)
	Ask    Ask
	// Began is told when the app accepted the certificate.
	Began func()
}

// errClientCert: the site asks who the app is, which only the app can say.
var errClientCert = errors.New("the site asks for a client certificate")

// errBlocked: see config.MITM.BlockRefused.
var errBlocked = errors.New("the app does not accept Snake's certificate, and its connections to this site are blocked")

// errNotAccepted ends the connection on which the app refused.
var errNotAccepted = errors.New("the app did not accept Snake's certificate")

// Intercept tries to take the connection over. done: it did, or refused
// it (err says why), and both connections are closed. Otherwise the caller joins the app
// with up, which is Up or a new one (nil with an error when none could be
// opened); nothing was sent on either and nothing read from the app.
func (m *Proxy) Intercept(r Request) (up net.Conn, done bool, err error) {
	c, ca := m.cfg.Load(), m.ca.Load()
	if c == nil || !c.On || ca == nil {
		return r.Up, false, nil
	}
	k := keyOf(r.App, r.Name)
	if p, ok := m.passes(k); ok {
		if p.site || !c.BlockRefused {
			return r.Up, false, nil
		}
		m.refused.Add(1)
		r.Up.Close()
		r.Client.Close()
		return nil, true, errBlocked
	}
	most := int64(m.MaxConns)
	if most <= 0 {
		most = DefaultMaxConns
	}
	defer m.active.Add(-1)
	if m.active.Add(1) > most {
		m.busy.Add(1)
		return r.Up, false, nil
	}

	// The site first: the app is only answered once it is known that the
	// site can be vouched for. Until then nothing was sent to the app, and
	// leaving the connection alone is still possible.
	site, up, err := m.connect(r, k, c.ECHOnly)
	if site == nil {
		return up, false, err
	}
	leaf, err := ca.Leaf(r.Name)
	if err != nil {
		site.Close()
		m.fail("%s: making a certificate: %v", r.Name, err)
		up, err = redial(r)
		return up, false, err
	}
	hidden := site.ConnectionState().ECHAccepted
	conf := &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
	if p := site.ConnectionState().NegotiatedProtocol; p != "" {
		conf.NextProtos = []string{p} // the app speaks what the site chose
	}
	app := tls.Server(r.Client, conf)
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	err = app.HandshakeContext(ctx)
	cancel()
	if err != nil {
		site.Close()
		r.Client.Close()
		if said(err) {
			m.letPass(k, pass{app: r.App, reason: "the app does not accept Snake's certificate"}, passFor)
		} else {
			m.strike(k, r.App)
		}
		m.fail("%s: the app did not accept the certificate: %v", r.Name, err)
		return nil, true, errNotAccepted
	}
	m.intercepted.Add(1)
	if hidden {
		m.hidden.Add(1)
	}
	if r.Began != nil {
		r.Began()
	}
	start := m.clock()
	// With content rules for this app and site, or the viewer open, the
	// connection is relayed as HTTP; otherwise as bytes.
	var sent int64
	talks := func() { m.talk(k, 1) }
	set := m.rules.Load().For(r.App, r.Name)
	o := &open{app: r.App, name: r.Name}
	m.track(o, true)
	defer m.track(o, false)
	proto := site.ConnectionState().NegotiatedProtocol
	if proto == "" && slices.Contains(r.ALPN, "http/1.1") {
		proto = "http/1.1" // the site does not say
	}
	if (proto == "h2" || proto == "http/1.1") && (set != nil || m.Hub.Watching()) {
		rules := func() *inspect.Set { return m.rules.Load().For(r.App, r.Name) }
		sent = relayHTTP(app, site, proto, r.Name, r.App, rules, &m.Hub, talks, func(stop func()) { m.begun(o, true, stop) })
	} else {
		if proto == "h2" || proto == "http/1.1" {
			// Closed, both see a connection that was cut.
			m.begun(o, false, func() { app.NetConn().Close(); site.NetConn().Close() })
		}
		sent = relay(app, site, talks)
	}
	if sent > 0 {
		m.talk(k, -1)
	} else if m.clock().Sub(start) < silentWithin {
		m.strike(k, r.App)
	}
	return nil, true, nil
}

func redial(r Request) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	return r.Redial(ctx)
}

// connect opens Snake's TLS connection to the site on r.Up. Without one it
// gives back a connection to join the app with.
func (m *Proxy) connect(r Request, k key, echOnly bool) (site *tls.Conn, up net.Conn, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	ech := m.echOf(ctx, r.Ask, r.Name)
	if ech == nil && echOnly {
		m.noECH.Add(1)
		return nil, r.Up, nil
	}
	raw := r.Up
	for first := true; ; first = false {
		conf := &tls.Config{ServerName: r.Name, NextProtos: r.ALPN, RootCAs: m.Roots, MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return nil, errClientCert
			}}
		if ech != nil {
			conf.MinVersion = tls.VersionTLS13 // ECH needs it
			conf.EncryptedClientHelloConfigList = ech
		}
		site = tls.Client(&noticing{Conn: raw}, conf)
		if err = site.HandshakeContext(ctx); err == nil {
			return site, nil, nil
		}
		raw.Close()
		again := false
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && first {
			// The site proved who it is and turned the configuration down:
			// with new keys, or because it no longer does ECH.
			if ech = nil; len(rej.RetryConfigList) > 0 {
				ech = rej.RetryConfigList
				m.ech.put(r.Name, ech, echMinTTL, m.clock())
			} else {
				m.ech.put(r.Name, nil, echRejectedTTL, m.clock())
			}
			again = ech != nil || !echOnly
		}
		if !again {
			break
		}
		if raw, err = r.Redial(ctx); err != nil {
			return nil, nil, err
		}
	}
	if errors.Is(err, errClientCert) {
		m.letPass(k, pass{app: r.App, reason: errClientCert.Error(), site: true}, passFor)
	} else {
		m.siteErr.Add(1)
		p, long := pass{app: r.App, reason: "Snake could not verify the site", site: true}, badSiteFor
		if op := (*net.OpError)(nil); errors.As(err, &op) && op.Op != "remote error" && !op.Timeout() || errors.Is(err, io.EOF) {
			p.reason, long = "Snake could not reach the site", noSiteFor
		}
		m.letPass(k, p, long)
	}
	m.fail("%s: %v", r.Name, err)
	up, err = redial(r)
	return nil, up, err
}

// said reports whether a handshake failed because the app said no (an
// alert), not because it or the connection went away.
func said(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error" && !strings.Contains(err.Error(), "user canceled")
}

// talk counts a connection on which the app sends (1) until it ends (-1).
func (m *Proxy) talk(k key, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.talking == nil {
		m.talking = map[key]int{}
	}
	if m.talking[k] += n; m.talking[k] <= 0 {
		delete(m.talking, k)
	}
	delete(m.strikes, k)
}

// strike counts a silent refusal. While another connection of the app to
// the site is in use, it is none: programs open some they never need.
func (m *Proxy) strike(k key, app config.App) {
	m.mu.Lock()
	if m.talking[k] > 0 {
		m.mu.Unlock()
		return
	}
	if m.strikes == nil || len(m.strikes) >= passMax {
		m.strikes = map[key]int{}
	}
	m.strikes[k]++
	n := m.strikes[k]
	m.mu.Unlock()
	if n >= silentStrikes {
		m.letPass(k, pass{app: app, reason: "the app hung up several times: it seems not to accept Snake's certificate"}, passFor)
	}
}

// open is an intercepted connection. A change of the settings ends those
// that it makes wrong: they can live for hours.
type open struct {
	app  config.App
	name string
	http bool   // relayed as HTTP: the rules of now apply to each request
	stop func() // nil: it is not to be ended
}

func (m *Proxy) track(o *open, on bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !on {
		delete(m.open, o)
		return
	}
	if m.open == nil {
		m.open = map[*open]bool{}
	}
	m.open[o] = true
}

// begun says how the connection is relayed and what ends it.
func (m *Proxy) begun(o *open, http bool, stop func()) {
	m.mu.Lock()
	o.http, o.stop = http, stop
	m.mu.Unlock()
	m.recheck(o) // the settings may have changed since it was decided
}

// recheck ends a connection that is no longer to be intercepted, once its
// requests are answered, and at once one that rules are for now though it
// is relayed as bytes.
func (m *Proxy) recheck(o *open) {
	c := m.cfg.Load()
	wanted := c != nil && c.On && c.Covers(o.name)
	ruled := wanted && m.rules.Load().For(o.app, o.name) != nil
	m.mu.Lock()
	stop := o.stop
	if o.http && wanted || !o.http && !ruled {
		stop = nil
	} else {
		o.stop = nil
	}
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (m *Proxy) letPass(k key, p pass, long time.Duration) {
	now := m.clock()
	p.until = now.Add(long)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pass) >= passMax {
		for k, p := range m.pass {
			if !now.Before(p.until) {
				delete(m.pass, k)
			}
		}
		for k := range m.pass {
			if len(m.pass) < passMax*3/4 {
				break
			}
			delete(m.pass, k)
		}
	}
	if m.pass == nil {
		m.pass = map[key]pass{}
	}
	m.pass[k] = p
	delete(m.strikes, k)
}

// noticing notices a connection that ends below TLS, without the goodbye
// that says all of it has arrived. (crypto/tls takes that for an end.)
type noticing struct {
	net.Conn
	ended atomic.Bool

	mu   sync.Mutex
	over bool
	f    func()
}

func (c *noticing) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.ended.Store(true)
		c.end()
	}
	return n, err
}

func (c *noticing) Close() error {
	defer c.end()
	return c.Conn.Close()
}

func (c *noticing) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over = true; c.f != nil {
		go c.f()
		c.f = nil
	}
}

// then has f called once the connection has ended, on either side.
func (c *noticing) then(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		go f()
		return
	}
	c.f = f
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }} // a TLS record

// relay copies both ways until both directions ended, or one has and
// nothing arrives any more, and closes both. It returns how much the app
// sent; talks is called when it sends for the first time.
func relay(app, site *tls.Conn, talks func()) int64 {
	defer site.Close()
	defer app.Close()
	var last atomic.Int64 // since base, when something last arrived
	base := time.Now()
	type end struct {
		fromApp bool
		n       int64
		clean   bool
	}
	ends := make(chan end, 2)
	pipe := func(dst, src *tls.Conn, fromApp bool) {
		bp := bufs.Get().(*[]byte)
		defer bufs.Put(bp)
		e := end{fromApp: fromApp}
		for {
			n, err := src.Read(*bp)
			if n > 0 {
				last.Store(int64(time.Since(base)))
				if fromApp && e.n == 0 {
					talks()
				}
				e.n += int64(n)
				if _, werr := dst.Write((*bp)[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				e.clean = err == io.EOF
				if c, ok := src.NetConn().(*noticing); ok && c.ended.Load() {
					e.clean = false
				}
				break
			}
		}
		if e.clean {
			dst.CloseWrite()
		}
		ends <- e
	}
	go pipe(site, app, true)
	go pipe(app, site, false)
	e := <-ends
	var sent int64
	add := func(e end) {
		if e.fromApp {
			sent = e.n
		}
	}
	add(e)
	if e.clean {
		t := time.NewTicker(halfOpen / 4)
		defer t.Stop()
		began := time.Since(base)
		for {
			select {
			case e = <-ends:
				add(e)
				return sent
			case <-t.C:
			}
			if quiet := time.Since(base) - max(began, time.Duration(last.Load())); quiet > halfOpen {
				break
			}
		}
	}
	if !e.clean && !e.fromApp {
		app.NetConn().Close() // cut off, as the site's side was: the app is to notice
	}
	app.Close()
	site.Close()
	add(<-ends)
	return sent
}

// Status returns a snapshot.
func (m *Proxy) Status() Status {
	s := Status{Active: m.active.Load(), Intercepted: m.intercepted.Load(), Hidden: m.hidden.Load(), NoECH: m.noECH.Load(),
		SiteErr: m.siteErr.Load(), Busy: m.busy.Load(), Passed: m.passed.Load(), Refused: m.refused.Load(),
		QUICDropped: m.quicDropped.Load(), List: []Passed{}}
	c, ca := m.cfg.Load(), m.ca.Load()
	s.On = c != nil && c.On
	m.mu.Lock()
	defer m.mu.Unlock()
	if ca != nil {
		in := ca.Info()
		s.CA = &in
		if err := ca.Usable(); err != nil && s.On {
			s.Problem = err.Error()
		}
	} else if m.caErr != nil && s.On {
		s.Problem = m.caErr.Error()
	}
	now := m.clock()
	for k, p := range m.pass {
		if now.Before(p.until) {
			s.List = append(s.List, Passed{App: p.app, Name: k.name, Until: p.until, Reason: p.reason, Blocked: s.On && c.BlockRefused && !p.site})
		}
	}
	slices.SortFunc(s.List, func(a, b Passed) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.App.ID+a.App.Path, b.App.ID+b.App.Path)
	})
	if m.lastErr != "" {
		s.LastError, s.LastErrorAt = m.lastErr, m.lastAt.Format(time.RFC3339)
	}
	return s
}
