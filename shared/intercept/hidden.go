package intercept

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/mitm"
)

// Connections on which the app hides the site's name itself (ECH), with a key
// that Snake could not leave out of an answer: browsers that look names up
// themselves, encrypted (config.MITM.OpenECH).
//
// The app's hello says an outer name, that of the company that carries the
// site. Snake answers under that name that its key is an old one, and gives
// the app one of its own to try again with. In that second hello Snake reads
// the site's name. A listed site is intercepted as always. Any other hello is
// hidden again with the real key and sent on: the TLS connection inside is
// the app's and the site's, and nobody on the way sees the name.
//
// This is only done to apps that did accept the certificate before: any other
// would fail at every site behind the outer name.

const (
	frontFor     = time.Hour
	probeTimeout = 3 * time.Second
	// letFor is how soon an app tries again with the keys that a site
	// answered an old one with.
	letFor = 5 * time.Second
	// letMost bounds the second tries that are waited for at a time.
	letMost = 64
)

// front is what is known of a name that an app said in a hello with the ECH
// extension. Its fields are under Proxy.mu.
type front struct {
	once sync.Once
	carrier
	until time.Time // zero: it is being asked
}

type carrier struct {
	*mitm.Front              // nil: it is a site's own name
	key         *mitm.OwnKey // that apps are given for it
	err         error        // it could not be asked lately, at dst
	dst         string
	at          time.Time // when it was asked
}

// offers are the times that an app was given Snake's key for a name and has
// not come back with it.
type offers struct {
	n     int
	since time.Time
}

// errNotResealed ends a connection whose site cannot be reached hidden.
var errNotResealed = errors.New("Snake could not send the hidden connection on")

// opens reports whether an app's hidden connections are to be opened.
func (m *Proxy) opens(app config.App) bool {
	c, ca := m.cfg.Load(), m.ca.Load()
	// An app that is not known (iOS never tells) could be any.
	if c == nil || !c.On || !c.OpenECH || !c.anywhere || !app.Known() || ca == nil || ca.Usable() != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.accepted[keyOf(app, everySite)]
}

// OpensHidden reports whether Snake offers its key to the app.
func (m *Proxy) OpensHidden(app config.App) bool { return m.opens(app) }

// OwnKeyFor reports whether apps may have been given a key of Snake's for the
// name: a connection that says it, with the ECH extension, is for Hidden,
// also when the name is known not to stand for another (Request.Seen).
func (m *Proxy) OwnKeyFor(name string) bool {
	_, ok := m.known(name)
	return ok
}

// known returns what is known of the name if there is a key for it.
func (m *Proxy) known(name string) (carrier, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.fronts[name]; f != nil && f.key != nil {
		return f.carrier, true
	}
	return carrier{}, false
}

// frontOf finds out about a name, over a connection of its own.
func (m *Proxy) frontOf(r Request, name string) carrier {
	c := m.ask(r, name)
	if c.err != nil && c.dst != r.Dst {
		c = m.ask(r, name) // that says nothing about this address
	}
	return c
}

func (m *Proxy) ask(r Request, name string) carrier {
	now := m.clock()
	m.mu.Lock()
	f := m.fronts[name]
	if f == nil || !f.until.IsZero() && (!now.Before(f.until) || f.err != nil && f.dst != r.Dst) {
		if m.fronts == nil || len(m.fronts) >= passMax {
			m.fronts = map[string]*front{}
		}
		next := &front{}
		if f != nil {
			next.carrier = f.carrier // apps may have the key still
		}
		f = next
		m.fronts[name] = f
	}
	old := f.carrier
	m.mu.Unlock()
	f.once.Do(func() {
		var list []byte
		if old.Front == nil { // else it is known to be the name of others
			list = m.echOf(context.Background(), r.Ask, name) // with a time limit of its own
		}
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		defer cancel()
		got, long := old, frontFor
		got.dst, got.at = r.Dst, now
		got.Front, got.err = m.frontAt(ctx, r, name, list)
		if got.err == nil && (got.key == nil || got.Front != nil && got.Has(got.key.ID())) {
			got.key, got.err = mitm.NewOwnKey(name, got.Front)
		}
		if got.err != nil {
			got.Front, got.key, long = old.Front, old.key, badSiteFor
			if op := (*net.OpError)(nil); errors.As(got.err, &op) && op.Op != "remote error" {
				long = noSiteFor
			}
			if old.Front != nil {
				// Its certificate vouched for it. Any server can say that
				// this name stands for it, and not be the right one.
				got.err, long = nil, noSiteFor
			}
		}
		m.mu.Lock()
		f.carrier, f.until = got, m.clock().Add(long)
		m.mu.Unlock()
	})
	m.mu.Lock()
	defer m.mu.Unlock()
	return f.carrier
}

// frontAt asks the site. A name that Snake's connection to it would hide,
// with list, is not shown for that either.
func (m *Proxy) frontAt(ctx context.Context, r Request, name string, list []byte) (*mitm.Front, error) {
	if own, err := mitm.OwnName(ctx, r.Redial, name, list, m.Roots); own || err != nil {
		return nil, err
	}
	conn, err := r.Redial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return mitm.Probe(ctx, conn, name, m.Roots)
}

// renew has a site asked again: it has turned one of its keys down.
func (m *Proxy) renew(name string, c carrier) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.fronts[name]; f != nil && f.Front == c.Front && !f.until.IsZero() {
		f.until = m.clock()
	}
}

// HiddenQUIC reports whether a QUIC connection with the ECH extension, that
// says a name which may stand for another, is to be refused, so that the app
// takes TCP, where Hidden can tell.
func (m *Proxy) HiddenQUIC(app config.App, policy int, name string) bool {
	if !m.opens(app) {
		return false
	}
	if _, ok := m.passes(keyOf(app, name), false); ok {
		return false
	}
	m.mu.Lock()
	f := m.fronts[name]
	own := f != nil && m.clock().Before(f.until) && f.Front == nil && f.err == nil
	m.mu.Unlock()
	if own {
		return m.DropsQUIC(context.Background(), app, policy, name, nil)
	}
	m.quicDropped.Add(1)
	return true
}

// Hidden is Intercept for a connection whose hello has the ECH extension and
// may hide the site's name behind r.Name. Besides, it returns what is to be
// joined with up in place of r.Client.
func (m *Proxy) Hidden(r Request) (client, up net.Conn, done bool, err error) {
	h, client := mitm.ReadHidden(r.Client)
	r.Client = client
	if h == nil {
		return client, r.Up, false, nil
	}
	outer := keyOf(r.App, r.Name)
	// First its second try: it goes nowhere else, whatever has changed.
	if f, ok := m.known(r.Name); ok && h.ID == f.key.ID() {
		if in, err := f.key.Open(h); err == nil && in.ServerName != "" {
			m.mu.Lock()
			delete(m.offered, outer)
			delete(m.strikes, outer)
			m.mu.Unlock()
			if f.Front == nil { // the site has begun to use ECH since
				own := f.key
				m.renew(r.Name, f)
				f = m.frontOf(r, r.Name)
				f.key = own // that the hello was made with
			}
			return m.inner(r, f, h, in.ServerName, in.ALPN)
		}
	}
	// plain is for a name that is the site's own. A made-up extension makes
	// nothing of the key that comes with the certificate. An app that did
	// hide a name (the site has begun to use ECH, or changed its keys) would
	// take it, without one, that the site no longer does, and show the name.
	plain := func() (net.Conn, net.Conn, bool, error) {
		if m.Wants(r.App, r.Policy, r.Name) {
			if f, ok := m.known(r.Name); ok {
				r.offer = f.key.TLS()
			}
			up, done, err := m.Intercept(r)
			return client, up, done, err
		}
		if m.Exposes(r.App, r.Name, r.ECH) {
			r.Up.Close()
			return client, nil, true, ErrExposes
		}
		return client, r.Up, false, nil
	}
	_, passed := m.passes(outer, false)
	if passed || h.Early || !m.opens(r.App) {
		if r.Seen {
			return plain()
		}
		return client, r.Up, false, nil
	}
	f := m.frontOf(r, r.Name)
	if !r.Seen {
		// The app looked it up where nobody could see, so Snake asks nobody
		// either.
		r.Ask = nil
	}
	if f.err == nil && f.Front != nil && !f.Has(h.ID) && m.clock().Sub(f.at) >= mitm.MinTTL {
		// The app may have a newer key than Snake: some sites change theirs
		// every hour.
		m.renew(r.Name, f)
		f = m.frontOf(r, r.Name)
	}
	switch {
	case f.err != nil:
		if r.Seen {
			return plain()
		}
		return client, r.Up, false, nil
	case f.Front == nil:
		return plain()
	case !f.Has(h.ID):
		// Made up too, or a key that the site no longer has.
		if r.Seen || m.Wants(r.App, r.Policy, r.Name) {
			return plain()
		}
		// Such a key the site answers with its new ones, and turned down again
		// after that the app would give the site up.
		return &goesOn{Conn: client, app: m.letNext(outer)}, r.Up, false, nil
	case m.isLet(outer):
		return client, r.Up, false, nil
	}
	r.Up.Close()
	defer client.Close()
	return client, nil, true, m.offerKey(r, outer, f)
}

// second is the second try of an app that is to come: it is let through until
// then.
type second struct{ until time.Time }

// letNext leaves one of the app's next hidden connections there alone. The
// function takes that back.
func (m *Proxy) letNext(k key) func() {
	now := m.clock()
	one := &second{now.Add(letFor)}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.let == nil || len(m.let) >= passMax {
		m.let = map[key][]*second{}
	}
	l := slices.DeleteFunc(m.let[k], func(s *second) bool { return !now.Before(s.until) })
	if len(l) < letMost {
		l = append(l, one)
	}
	m.let[k] = l
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if at := slices.Index(m.let[k], one); at >= 0 {
			m.setLet(k, slices.Delete(m.let[k], at, at+1))
		}
	}
}

func (m *Proxy) setLet(k key, l []*second) {
	if len(l) == 0 {
		delete(m.let, k)
	} else {
		m.let[k] = l
	}
}

// isLet uses one up. Of an app's hellos for one outer name nobody can tell
// which is the second try, so another one may take its place.
func (m *Proxy) isLet(k key) bool {
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := slices.DeleteFunc(m.let[k], func(s *second) bool { return !now.Before(s.until) })
	if len(l) == 0 {
		delete(m.let, k)
		return false
	}
	m.setLet(k, slices.Delete(l, 0, 1))
	return true
}

// goesOn notices an app that goes on after the site's answer: its key was
// made up. One that is turned down ends the connection with an alert.
type goesOn struct {
	net.Conn
	app  func()
	head []byte // of the TLS record that is read
	left int    // of its contents
	ends bool   // the handshake: its first encrypted record came
}

func (g *goesOn) Read(b []byte) (int, error) {
	n, err := g.Conn.Read(b)
	for p := b[:n]; len(p) > 0 && g.app != nil; {
		if g.left > 0 {
			k := min(g.left, len(p))
			g.left, p = g.left-k, p[k:]
			continue
		}
		k := min(5-len(g.head), len(p))
		g.head, p = append(g.head, p[:k]...), p[k:]
		if len(g.head) < 5 {
			break
		}
		size := int(g.head[3])<<8 | int(g.head[4])
		if g.head[0] == 23 {
			if g.ends && !endsHandshake(size) {
				g.app()
				g.app = nil
			}
			g.ends = true
		}
		g.head, g.left = g.head[:0], size
	}
	return n, err
}

// endsHandshake reports whether an encrypted record is as long as what an app
// sends before it is turned down for good: Finished with either hash, no
// certificate, and an alert, each with its type and 16 bytes of the AEAD. Some
// apps put all of it but the alert in the first record, of any length.
func endsHandshake(size int) bool {
	switch size - 17 {
	case 4 + 32, 4 + 48, 4 + 4, 2:
		return true
	}
	return false
}

func (g *goesOn) CloseWrite() error {
	if c, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return g.Conn.Close()
}

// offerKey answers under the outer name, turns the app's key down and gives
// it Snake's.
func (m *Proxy) offerKey(r Request, outer key, f carrier) error {
	ca := m.ca.Load()
	if ca == nil || !m.mayOffer(r.App, outer) {
		return errNotResealed
	}
	leaf, err := ca.Leaf(r.Name)
	if err != nil {
		return err
	}
	c := tls.Server(r.Client, &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS13, NextProtos: r.ALPN,
		EncryptedClientHelloKeys: f.key.TLS(), SessionTicketsDisabled: true})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		if m.ca.Load() == ca && said(err) {
			m.letPass(outer, pass{app: r.App, reason: "the app does not accept Snake's certificate"}, passFor)
		}
		return errNotAccepted
	}
	// The app ends it now. One that sends something had made its key up and
	// hit upon a real one's id: it means the outer name itself.
	c.SetDeadline(time.Now().Add(probeTimeout))
	if n, _ := c.Read(make([]byte, 1)); n > 0 {
		m.letNext(outer)
		return errNotResealed
	}
	return nil
}

// mayOffer notes that an app is given Snake's key. One that never comes back
// with it is left alone.
func (m *Proxy) mayOffer(app config.App, outer key) bool {
	now := m.clock()
	m.mu.Lock()
	o := m.offered[outer]
	if o.n == 0 {
		o.since = now
	}
	o.n++
	if m.offered == nil || len(m.offered) >= passMax {
		m.offered = map[key]offers{}
	}
	m.offered[outer] = o
	m.mu.Unlock()
	if o.n <= silentStrikes || now.Sub(o.since) < handshakeTimeout {
		return true
	}
	m.letPass(outer, pass{app: app, reason: "the app does not try again with the key that Snake offers"}, passFor)
	m.mu.Lock()
	delete(m.offered, outer)
	m.mu.Unlock()
	return false
}

// inner is a connection to a site whose name the app hid with Snake's key.
func (m *Proxy) inner(r Request, f carrier, h *mitm.Hidden, name string, alpn []string) (client, up net.Conn, done bool, err error) {
	up = r.Up
	// The site may have ended its ECH: then its name can only be said where
	// the app says it already.
	hidden := f.err == nil && f.Front != nil
	if r.PolicyOf != nil {
		r.Policy = r.PolicyOf(name)
	}
	if (hidden || f.err == nil && name == r.Name) && m.Wants(r.App, r.Policy, name) {
		in := r
		in.Name, in.ALPN, in.Ask, in.keys = name, alpn, nil, f.key.TLS()
		in.To, in.AskTo = "", nil // a rule about the outer name
		if hidden {
			in.list = f.List
		}
		if up, done, err = m.Intercept(in); done || err != nil {
			return r.Client, up, done, err
		}
	}
	if !hidden {
		up.Close()
		r.Client.Close()
		return nil, nil, true, errNotResealed
	}
	// Not listed, or it cannot be intercepted: hidden again, unread.
	client = h.Rest
	own := f.key // that the hello was made with
	fail := func(err error) (net.Conn, net.Conn, bool, error) {
		client.Close()
		return nil, nil, true, err
	}
	for first := true; ; first = false {
		end := time.Now().Add(handshakeTimeout)
		client.SetDeadline(end)
		up.SetDeadline(end)
		if err = mitm.Reseal(client, up, own, h, f.Front); err == nil {
			break
		}
		up.Close()
		if errors.Is(err, mitm.ErrRejectedLate) {
			m.renew(r.Name, f) // for the app's next try
		}
		if !first || !errors.Is(err, mitm.ErrRejected) {
			return fail(errNotResealed)
		}
		m.renew(r.Name, f)
		now := m.frontOf(r, r.Name)
		if now.err != nil || now.Front == nil || now.Front == f.Front {
			return fail(errNotResealed) // the app begins again
		}
		f = now
		if up, err = redial(r); err != nil {
			return fail(err)
		}
	}
	client.SetDeadline(time.Time{})
	up.SetDeadline(time.Time{})
	return client, up, false, nil
}
