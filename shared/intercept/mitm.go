// Package intercept intercepts HTTPS (config.MITM), for the client core on
// its device and for the router (snake) for the devices behind it: for the
// listed sites it answers an app's TLS connection with a certificate of
// an authority of its own and opens its own TLS connection to the site,
// with Encrypted Client Hello (ECH) where the site offers it, so that the
// site's name does not appear in clear on the way there (unless
// config.MITM.ECHAsSent).
//
// The comments call what connects "the app". On the router that is a whole
// device, or a program on it that can be told by its ClientHello.
//
// It only takes a connection when all of this holds:
//   - interception is on and the server name is one of the listed sites,
//   - the site offers ECH, or its name may be sent in clear (not ECHOnly),
//   - Snake's own handshake with the site succeeded, with a certificate
//     valid for the name by the system's roots,
//   - the app has not refused Snake's certificate for this name lately, nor
//     said that it does not know the authority.
//
// In every other case the connection is left untouched and the app does
// its own TLS with the site. The site's certificate is checked against the
// system's roots only: what else an app asks of one (browsers want proof
// that it was logged publicly, and have their own lists of revoked ones) is
// not checked for the connections Snake takes over.
package intercept

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/intercept/inspect"
	"github.com/irisariuan/snake-core/shared/mitm"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// firstTimeout is for the first of two names a site is asked for: some
// servers say nothing at all to one they do not know.
var firstTimeout = 4 * time.Second

const (
	handshakeTimeout = 10 * time.Second
	passFor          = 24 * time.Hour
	// A site that Snake cannot vouch for, or that does not answer its
	// hello, is not tried again for each connection; one that could not be
	// reached is sooner.
	badSiteFor = 5 * time.Minute
	noSiteFor  = 30 * time.Second
	// While fake: lines answer without the site, any other request gets an
	// error page, so it is tried again soon.
	fakeSiteFor = 5 * time.Second
	ledFor      = time.Hour
	// strippedFor is how long a configuration taken out of an answer stands
	// in for one that cannot be looked up.
	strippedFor = 24 * time.Hour
	// An app that ends the handshake without a word, or completes it and
	// hangs up without sending anything, this many times in a row is taken
	// to refuse the certificate (those that pin one check after the
	// handshake).
	silentStrikes = 3
	silentWithin  = 5 * time.Second
	passMax       = 4096
	bareApps      = 64 // that ask about one site
	// asksFor is how long an app that looks a site up itself is taken to do
	// so for all sites.
	asksFor = 10 * time.Minute
)

// DefaultMaxConns is how many connections are intercepted at once, unless
// the Proxy is told otherwise; further ones pass through untouched.
const DefaultMaxConns = 256

// Proxy intercepts the connections it is given. Its exported fields are
// set before it is used.
type Proxy struct {
	Path  string         // the file of the certificate authority
	Roots *x509.CertPool // verify the sites (nil: the system's)

	// Load and Create read and make the authority of a program that keeps it
	// in its own way (nil: LoadCA and CreateCA with Path). Load says
	// os.ErrNotExist when there is none, and only then one is made. Neither
	// may call the Proxy.
	Load   func() (*CA, error)
	Create func(now time.Time) (*CA, error)
	// Blocked is what an app gets for a message a content rule blocked
	// ("": the text for a device).
	Blocked string
	// Trusted is told, in a goroutine of its own, of each intercepted
	// connection on which an app sent something: it accepts ca, which may
	// have been replaced since.
	Trusted func(app config.App, ca *CA)
	// ManyPrograms: an App stands for a whole device. With
	// config.MITM.BlockRefused a site that fails, or asks for a client
	// certificate, is then left alone only for connections to the same
	// address that offer the same protocols (ALPN), and QUIC to it stays
	// refused: one program can make a site fail for itself, with a protocol
	// that it does not speak or an address that is not the site's, and must
	// not open it unread to the others.
	ManyPrograms bool
	// Log is given what goes wrong. It names sites, so it is only for a log
	// that may (nil: only Status has the last one). Several connections may
	// call it at once.
	Log func(text string)

	// Extensions asks the extensions that extension: lines name (nil: they
	// all count as failed).
	Extensions inspect.Extensions
	// Call asks a function that an extension declares for the rules, about an app's
	// connection to a site; nil: none has an answer. Several requests ask at the same
	// time. Started is told which triggers an extension started while it looked at such
	// a connection.
	Call    func(app config.App, site string, q *hiss.Call) ruleset.Told
	Started func(app config.App, site, extension string, all []extension.Start)

	// Sessions has the variables of rules in version 2, and which sites a device
	// is connected with; Network answers their network(...) (known false: it is
	// not known now). Both are set before the first use (nil: neither is known).
	Sessions *ruleset.Sessions
	Network  func(name string) (v hiss.Value, known bool)

	// Window bounds what waits in memory of an HTTP/2 message. It is set
	// before the first use.
	Window mitm.Window

	// Hub keeps what is relayed for the live viewer.
	Hub inspect.Hub

	cfg atomic.Pointer[settings]
	ca  atomic.Pointer[CA]

	ech mitm.ECHCache
	// stripped are the configurations taken out of answers: a program that
	// was not given one relies on Snake to hide the name.
	stripped mitm.ECHCache
	// told is what sites said themselves when they turned a configuration
	// down: it counts more than what a lookup says.
	told mitm.ECHCache
	// owed is until when (Unix nanoseconds) some answer without a
	// configuration may be in use.
	owed   atomic.Int64
	active atomic.Int64
	limit  atomic.Int64 // Limit

	setMu sync.Mutex // Configure, NewCA and SetCA, one at a time
	mu    sync.Mutex
	caErr error
	pass  map[key]pass
	ended atomic.Uint64 // counts EndFakes
	// strikes count silent refusals in a row.
	strikes map[key]int
	open    map[*open]bool
	// talking counts the intercepted connections open now on which the app
	// has sent something: it accepts the certificate.
	talking map[key]int
	// accepted are the apps (key.name is everySite) that sent something on
	// an intercepted connection: they know the authority.
	accepted map[key]bool
	// fronts are the outer names that apps said, see Hidden.
	fronts map[string]*front
	// let are the second tries that are left alone when they come.
	let map[key][]*second
	// offered counts the keys of Snake's that apps did not use.
	offered map[key]offers
	// led are the sites that had to be asked for the second name, until when
	// (other).
	led map[led]time.Time
	// bare are the sites whose answers were given out without their
	// configuration, whole those that keep theirs for an app for now, and
	// asking when an app last looked a site up itself (key.app).
	bare    map[string]*bareSite
	whole   map[key]wholeSite
	asking  map[string]time.Time
	lastErr string
	lastAt  time.Time

	intercepted, hidden, noECH, siteErr, busy, passed, refused, quicDropped, echRetried, denied atomic.Uint64

	now func() time.Time
}

// settings are those in use.
type settings struct {
	config.MITM
	// policies are the lists of single policies, by id, and by config.Led.
	policies map[int]list
	// anywhere: some site is opened for some policy.
	anywhere bool
	// asks: some rules use names of an extension.
	asks bool
}

// later runs f, which goes through the open connections by their rules: on its own if
// those can ask a script about each, so that nothing that protects waits for it.
func (s *settings) later(f func()) {
	if s.asks {
		go f()
		return
	}
	f()
}

// list is a policy's list: it counts for the connections the policy takes (0:
// for those that none takes).
type list struct {
	sites *sitelist.List
	rules *inspect.Set
	hiss  *hissList // in place of sites, for a policy in version 2
}

// of is a policy's list. One without a list of its own for the connections
// that its rules lead elsewhere (config.Led) has the same for them.
func (s *settings) of(policy int) list {
	if l, ok := s.policies[policy]; ok || policy >= 0 {
		return l
	}
	return s.policies[config.Led(policy)]
}

// any reports whether some site is opened for a policy's connections.
func (s *settings) any(policy int) bool {
	l := s.of(policy)
	return l.sites.Any() || l.hiss.any(policy)
}

// covers reports whether a site is opened for an app's connections that a policy
// takes (0: no policy took them).
func (s *settings) covers(policy int, app config.App, name string) bool {
	l := s.of(policy)
	if l.hiss != nil {
		return l.hiss.covers(policy, app, name)
	}
	own := l.sites
	return own.Covers(name) && !own.Excludes(name)
}

// rulesFor is what is done with an app's connections to a site; nil: nothing.
func (s *settings) rulesFor(policy int, app config.App, name string) *inspect.Set {
	l := s.of(policy)
	set := l.rules.For(app, name)
	if l.hiss != nil && l.hiss.covers(policy, app, name) {
		return set.And(l.hiss.rulesFor(policy, app, name))
	}
	return set
}

// key is one app's connections to one site. way is only set for what is noted
// about the site itself with ManyPrograms: see siteKey.
type key struct{ app, name, way string }

// led is a site, and where a rule leads its connections.
type led struct{ name, to string }

type pass struct {
	app    config.App
	until  time.Time
	reason string
	// site: it is the site that needs it untouched, not the app that
	// refused, so it is never blocked (config.MITM.BlockRefused).
	site bool
	// unknown: the app does not know the authority. With
	// config.MITM.BlockRefused it is offered the certificate again on each
	// connection: refusing it blocks as well, and the site opens as soon as
	// the app has been told to trust it. A connection on which it cannot be
	// offered is closed.
	unknown bool
	// cert: the site asks for a client certificate, which only the app has.
	cert bool
	// brief: noted for fakeSiteFor, while fake: lines answer without the site.
	brief bool
}

// everySite is the name in a key that stands for all of an app's sites. It
// only lets through: with config.MITM.BlockRefused it does not count.
const everySite = "*"

func (k key) every() key { return key{app: k.app, name: everySite} }

// Passed is an app's connections to a site that are left alone (or, with
// config.MITM.BlockRefused, refused). The name "*" is every site.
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
	QUICDropped uint64 `json:"quic_dropped"`
	// ECHRetried counts handshakes repeated with the configuration the site
	// sent, and Denied those that an app did not finish, without those that
	// Refused counts.
	ECHRetried  uint64   `json:"-"`
	Denied      uint64   `json:"-"`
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

// Limit sets how many connections are intercepted at once (0:
// DefaultMaxConns). It may change at any time.
func (m *Proxy) Limit(n int) { m.limit.Store(int64(n)) }

func (m *Proxy) load() (*CA, error) {
	if m.Load != nil {
		return m.Load()
	}
	return LoadCA(m.Path)
}

func (m *Proxy) create() (*CA, error) {
	if m.Create != nil {
		return m.Create(m.clock())
	}
	return CreateCA(m.Path, m.clock())
}

// Configure sets what to intercept. Turning it on makes the authority the
// first time. An error is in Status too; nothing is intercepted then.
// policies is what single policies say (config.Config.Intercepts).
func (m *Proxy) Configure(c config.MITM, policies map[int]config.Intercept) error {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	var err error
	if m.ca.Load() == nil {
		var ca *CA
		if ca, err = m.load(); errors.Is(err, os.ErrNotExist) {
			if err = nil; c.On {
				ca, err = m.create()
			}
		}
		if ca != nil {
			m.ca.Store(ca)
		}
		m.mu.Lock()
		m.caErr = err
		m.mu.Unlock()
	}
	now := &settings{MITM: c, policies: map[int]list{}}
	named := map[int]*match.Set{} // by the policy: both its lists have the same
	for id, p := range policies {
		if len(p.Hiss) > 0 {
			h := m.compileHiss(p)
			now.policies[id] = list{hiss: h, rules: inspect.Compile(p.Content, nil)}
			now.anywhere = now.anywhere || h.any(-id)
			now.asks = now.asks || len(h.rules.Set().Uses) > 0
			continue
		}
		own := max(id, -id)
		if named[own] == nil && sitelist.HasNamed(p.Lines) {
			named[own] = sitelist.Named(p.Sites)
		}
		l := sitelist.CompileWith(p.Lines, named[own])
		now.policies[id] = list{sites: l, rules: inspect.Compile(p.Content, l.Actions)}
		now.anywhere = now.anywhere || l.Any()
	}
	m.cfg.Store(now)
	m.Hub.KeepUpTo(c.KeepBodies)
	m.mu.Lock()
	// What a site could not do says nothing once a rule leads elsewhere.
	maps.DeleteFunc(m.pass, func(_ key, p pass) bool { return p.site })
	open := slices.Collect(maps.Keys(m.open))
	m.mu.Unlock()
	now.later(func() {
		for _, o := range open {
			m.recheck(o)
		}
	})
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
	ca, err := m.create()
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

// SetCA uses an authority that is kept elsewhere: the router's helper gets
// the router's. With another one than before the apps are asked again.
func (m *Proxy) SetCA(ca *CA) {
	m.setMu.Lock()
	defer m.setMu.Unlock()
	old := m.ca.Swap(ca)
	m.mu.Lock()
	m.caErr = nil
	m.mu.Unlock()
	if old != nil && ca != nil && !old.Cert.Equal(ca.Cert) {
		m.Forget()
	}
}

// Forget has the apps that refused the certificate asked again.
func (m *Proxy) Forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pass, m.strikes, m.accepted, m.offered = nil, nil, nil, nil
}

// fail keeps what went wrong last, for Status.
func (m *Proxy) fail(f string, a ...any) {
	text := fmt.Sprintf(f, a...)
	m.mu.Lock()
	m.lastErr, m.lastAt = text, m.clock()
	m.mu.Unlock()
	if m.Log != nil {
		m.Log(text)
	}
}

// who names an app in such a text.
func who(app config.App) string {
	if app.Device != "" {
		return app.Device
	}
	return "the app"
}

func keyOf(app config.App, name string) key {
	return key{app: app.Device + "\x00" + app.ID + "\x00" + app.Path, name: name}
}

// On reports whether any connection of a policy (0: that no policy took) may
// be intercepted now.
func (m *Proxy) On(policy int) bool {
	c, ca := m.cfg.Load(), m.ca.Load()
	return c != nil && c.On && c.any(policy) && ca != nil && ca.Usable() == nil
}

// Fakes reports whether some requests of app to a site, on a connection that the
// policy took (0: none), and whether all are answered by fake: lines, so that
// the site is not needed for them. An app that refused the certificate gets no
// such answers.
func (m *Proxy) Fakes(app config.App, policy int, name string) (some, all bool) {
	if name == "" || !m.On(policy) {
		return false, false
	}
	c := m.cfg.Load()
	if !c.covers(policy, app, name) {
		return false, false
	}
	if some, all = c.rulesFor(policy, app, name).Fakes(name); !some {
		return false, false
	}
	if p, ok := m.passes(keyOf(app, name), c.BlockRefused); ok && (!p.site && !c.BlockRefused || p.cert && !all) {
		return false, false
	}
	return some, all
}

// Wants reports whether a connection of app to a site, which the policy took
// (0: none), is to be given to Intercept.
func (m *Proxy) Wants(app config.App, policy int, name string) bool {
	if name == "" || !m.On(policy) {
		return false
	}
	c := m.cfg.Load()
	if !c.covers(policy, app, name) {
		return false
	}
	if m.letsThrough(c, app, policy, name) {
		m.passed.Add(1)
		return false
	}
	// To be blocked: Intercept does it, and QUIC is no way around.
	return true
}

// letsThrough reports whether the app's connections to a site are left alone
// for now, although the site is on the list.
func (m *Proxy) letsThrough(c *settings, app config.App, policy int, name string) bool {
	p, ok := m.passes(keyOf(app, name), c.BlockRefused)
	if ok && p.site {
		if some, all := c.rulesFor(policy, app, name).Fakes(name); some && (all || !p.cert) {
			return false // they need no site
		}
	}
	if m.ManyPrograms && c.BlockRefused {
		return false // whose connection it is shows in Intercept
	}
	return ok && (p.site || !c.BlockRefused)
}

// siteKey is where it is noted that the site of the connection r cannot be
// intercepted: k, or with ManyPrograms and config.MITM.BlockRefused only the
// connections like this one.
func (m *Proxy) siteKey(c *settings, k key, r Request) key {
	if !m.ManyPrograms || !c.BlockRefused {
		return k
	}
	to := ""
	if r.Up != nil && r.Up.RemoteAddr() != nil {
		to = r.Up.RemoteAddr().String()
	}
	// The names of protocols are any bytes, and as many as the app likes.
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q", to, r.ALPN))
	k.way = string(sum[:16])
	return k
}

// passes returns what is noted about the app and the site, or with block
// (config.MITM.BlockRefused) unset about the app and every site.
func (m *Proxy) passes(k key, block bool) (pass, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := []key{k, k.every()}
	if block {
		keys = keys[:1]
	}
	var found pass
	some := false
	for _, k := range keys {
		p, ok := m.pass[k]
		if ok && !m.clock().Before(p.until) {
			delete(m.pass, k)
			ok = false
		}
		if ok && !p.site {
			return p, true // the app's own reason: fake: lines are not for it either
		}
		if ok {
			found, some = p, true
		}
	}
	return found, some
}

// blocks reports whether the app refused the certificate for the site and
// its connections there are to be blocked for that.
func (m *Proxy) blocks(k key) bool {
	if c := m.cfg.Load(); c == nil || !c.BlockRefused {
		return false
	}
	p, ok := m.passes(k, true)
	return ok && !p.site
}

// Blocks reports whether the app refused the certificate for the site and
// its connections there are to be blocked for that (config.MITM.BlockRefused):
// whoever leaves one alone before Intercept has it asks this first. An app
// here is what Intercept was told: a program of a device and the device
// itself are two. It says nothing about sites that Wants does not take (now).
func (m *Proxy) Blocks(app config.App, name string) bool { return m.blocks(keyOf(app, name)) }

// NoECH reports whether the site is known to have no ECH configuration. It
// never asks.
func (m *Proxy) NoECH(name string) bool {
	cfg, ok := m.ech.Get(name, m.clock())
	return ok && cfg == nil
}

// NoteQUICDrop counts a QUIC connection that was refused without DropsQUIC,
// which may have to ask.
func (m *Proxy) NoteQUICDrop() { m.quicDropped.Add(1) }

// DropsQUIC reports whether a QUIC connection of app to a site is to be
// refused, so that the app takes TCP.
func (m *Proxy) DropsQUIC(ctx context.Context, app config.App, policy int, name string, ask Ask) bool {
	if !m.Wants(app, policy, name) {
		return false
	}
	if _, all := m.Fakes(app, policy, name); all {
		m.quicDropped.Add(1)
		return true
	}
	if c := m.cfg.Load(); c.ECHOnly && !m.blocks(keyOf(app, name)) && m.echOf(ctx, ask, name) == nil {
		return false // it will not be intercepted
	}
	m.quicDropped.Add(1)
	return true
}

// ECHOf is the ECHConfigList that hides a site's name on Snake's connection to
// it, nil if there is none. The site is looked up with ask if it was not
// lately.
func (m *Proxy) ECHOf(ctx context.Context, ask Ask, name string) []byte {
	return m.echOf(ctx, ask, name)
}

// echOf returns the site's ECHConfigList (nil: it has none).
func (m *Proxy) echOf(ctx context.Context, ask Ask, name string) []byte {
	if _, err := netip.ParseAddr(name); err == nil {
		return nil // an address has no records
	}
	now := m.clock()
	if cfg, ok := m.ech.Get(name, now); ok {
		return cfg
	}
	if ask == nil {
		return m.ech.Again(name, 0, now)
	}
	ctx, cancel := context.WithTimeout(ctx, mitm.LookupTimeout)
	defer cancel()
	cfg, ttl, err := mitm.LookupECH(ctx, ask, name)
	if err != nil {
		m.fail("%s: looking up whether its name can be hidden: %v", name, err)
		ttl = 30 * time.Second // not for every connection
		if cfg = m.ech.Again(name, ttl, now); cfg != nil {
			return cfg // rather an old one than the name in clear
		}
	}
	if cfg == nil && (err != nil || m.anyBare(name)) {
		// Some app would hide the name with this one. The site says so if
		// it has a newer one; one that moved without it cannot, so a lookup
		// that finds none counts soon.
		if cfg, _ = m.stripped.Get(name, now); cfg != nil {
			ttl = 30 * time.Second
		}
	}
	m.ech.Put(name, cfg, ttl, now)
	return cfg
}

// anyBare: see Bare, for some app.
func (m *Proxy) anyBare(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.bare[name]
	return b != nil && m.clock().Before(b.until)
}

// StripECH is the answer to app's lookup of a site as the app gets it (see
// config.MITM.OpenECH): without the site's ECH configuration if its
// connections there, which policy takes, are to be intercepted.
func (m *Proxy) StripECH(app config.App, policy int, name string, answer []byte) []byte {
	c := m.cfg.Load()
	if c == nil || !c.On || !c.OpenECH || name == "" {
		return answer
	}
	to, https := mitm.Alias(answer)
	if !https {
		return answer
	}
	k := keyOf(app, name)
	m.asks(k.app)
	if to != "" {
		// The program looks this name up next, and says the first one to
		// the site, which may not be among those to intercept.
		m.mu.Lock()
		m.keepWholeLocked(key{app: anyApp, name: to}, passFor)
		m.mu.Unlock()
		return answer
	}
	if !m.On(policy) || !c.covers(policy, app, name) || m.active.Load() >= m.most() {
		return answer
	}
	// One that is let through untouched hides the name itself.
	if m.letsThrough(c, app, policy, name) {
		return answer
	}
	out, cfg, ttl, ok := mitm.StripECH(answer)
	if !ok || !m.giveBare(k) {
		return answer
	}
	now := m.clock()
	if _, told := m.told.Get(name, now); !told {
		m.ech.Put(name, cfg, ttl, now)
		m.stripped.Put(name, cfg, strippedFor, now)
	}
	return out
}

// bareSite is a site whose answers were given out without its configuration.
type bareSite struct {
	until time.Time            // some may be in use
	apps  map[string]time.Time // the same for each that asked (key.app)
}

// wholeSite is a site whose answers are left as they are for an app.
type wholeSite struct {
	until time.Time
	long  time.Duration // how long this time
}

// anyApp is the app in a key that stands for all of them.
const anyApp = "*"

// asks notes that an app looks HTTPS records up itself: what others were
// answered does not reach it. The system looks names up for the rest.
func (m *Proxy) asks(app string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.asking == nil || len(m.asking) >= passMax {
		m.asking = map[string]time.Time{}
	}
	m.asking[app] = m.clock()
}

// giveBare notes that an app is given an answer without the site's
// configuration. It reports whether that may be.
func (m *Proxy) giveBare(k key) bool {
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Before(m.whole[k].until) || now.Before(m.whole[key{app: anyApp, name: k.name}].until) {
		return false
	}
	// With no room to note who relies on Snake, no answer is changed.
	if len(m.whole) >= passMax {
		maps.DeleteFunc(m.whole, func(_ key, w wholeSite) bool { return !now.Before(w.until) })
	}
	b := m.bare[k.name]
	if b == nil && len(m.bare) >= passMax {
		maps.DeleteFunc(m.bare, func(_ string, b *bareSite) bool { return !now.Before(b.until) })
	}
	if len(m.whole) >= passMax || b == nil && len(m.bare) >= passMax {
		return false
	}
	if m.bare == nil {
		m.bare = map[string]*bareSite{}
	}
	if b == nil || !now.Before(b.until) {
		b = &bareSite{apps: map[string]time.Time{}}
		m.bare[k.name] = b
	}
	if _, ok := b.apps[k.app]; !ok && len(b.apps) >= bareApps {
		maps.DeleteFunc(b.apps, func(_ string, until time.Time) bool { return !now.Before(until) })
		if len(b.apps) >= bareApps {
			return false
		}
	}
	b.until = now.Add(mitm.StrippedFor)
	b.apps[k.app] = b.until
	m.owed.Store(b.until.UnixNano())
	return true
}

// bareLocked returns the site if the app may use an answer about it that the
// configuration was taken out of, else nil.
func (m *Proxy) bareLocked(k key) *bareSite {
	b := m.bare[k.name]
	now := m.clock()
	if b == nil || !now.Before(b.until) || !now.Before(b.apps[k.app]) && now.Before(m.asking[k.app].Add(asksFor)) {
		return nil
	}
	return b
}

// keepWholeLocked leaves an app's answers about a site as they are, for long
// at least: each time that it is needed again soon after, for longer.
func (m *Proxy) keepWholeLocked(k key, long time.Duration) {
	now := m.clock()
	if m.whole == nil {
		m.whole = map[key]wholeSite{}
	}
	w, ok := m.whole[k]
	if !ok && len(m.whole) >= passMax {
		return // giveBare changes no answers now
	}
	if !now.Before(w.until) {
		if now.Sub(w.until) > w.long {
			w.long = 0 // that was another time
		}
		w.long = min(max(badSiteFor, 4*w.long), passFor)
		w.until = now.Add(w.long)
	}
	if until := now.Add(long); until.After(w.until) {
		w.until = until
	}
	m.whole[k] = w
}

// Owes reports whether some app may still use an answer that a site's
// configuration was taken out of.
func (m *Proxy) Owes() bool {
	c := m.cfg.Load()
	return c != nil && c.On && m.clock().UnixNano() < m.owed.Load()
}

// Bare reports whether the app may use an answer about the site that its
// configuration was taken out of: it says the name only because of that.
func (m *Proxy) Bare(app config.App, name string) bool {
	if !m.Owes() {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bareLocked(keyOf(app, name)) != nil
}

// Exposes reports whether a connection that is not intercepted would show
// the site's name because of such an answer. It is to be closed: the app's
// answers are whole for some time from now on, so it soon hides the name
// itself. ech: its hello has the ECH extension, which an app that can hide
// names sends to every site.
func (m *Proxy) Exposes(app config.App, name string, ech bool) bool {
	if !ech || !m.Owes() {
		return false
	}
	k, long := keyOf(app, name), time.Duration(0)
	if p, ok := m.passes(k, false); ok {
		long = p.until.Sub(m.clock()) // else it would be closed again before
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.bareLocked(k)
	if b == nil {
		return false
	}
	if m.clock().Before(b.apps[k.app]) {
		m.keepWholeLocked(k, long)
		return true
	}
	for app := range b.apps { // one of them asked for it
		m.keepWholeLocked(key{app: app, name: name}, long)
	}
	return true
}

// ErrExposes: see Exposes.
var ErrExposes = errors.New("Snake closed the connection so that the site's name is not shown; the app can hide it again within a few minutes")

func (m *Proxy) most() int64 {
	if n := m.limit.Load(); n > 0 {
		return n
	}
	return DefaultMaxConns
}

// Request is one connection that Wants took.
type Request struct {
	App config.App
	// Policy took the connection (0: none); config.Led of it: and one of its
	// rules led it elsewhere.
	Policy int
	Name   string   // the server name in its ClientHello
	ALPN   []string // the protocols in it
	ECH    bool     // it has the ECH extension
	// Client is the app's connection, from the ClientHello on.
	Client net.Conn
	// Ended is Proxy.Ended as it was before fake: lines were last found to
	// count for the connection.
	Ended uint64
	// Up is a connection to the site, with nothing sent on it yet, and
	// Redial opens another one the same way. Without them (nil) only what
	// fake: lines answer is answered: see Fakes.
	Up     net.Conn
	Redial func(ctx context.Context) (net.Conn, error)
	// Later opens one for a request that was held: long after, so the
	// policies decide anew. Without it (nil) a held request is refused when
	// its connection has ended meanwhile. It also gives what to ask about the
	// site then, on the way of the new connection (nil: as Ask and AskTo).
	Later func(ctx context.Context) (net.Conn, Ask, error)
	Ask   Ask
	// Elsewhere is the way to other sites for requests on this connection that
	// a rewrite: line leads there: the one the policies have for the connection
	// itself, unless they block the other site. nil: such requests fail.
	Elsewhere Way
	// To is where a redirect: rule of Policy leads the connection, a name or
	// an address, and AskTo asks about it; "": nowhere else. The site is asked
	// for as To, and has to prove that. One that cannot is asked for as Name;
	// with an address the other way round (namesOf).
	// It counts only for a site on the policy's own list: that waits for the
	// person's yes when another device changed where a rule leads
	// (config.Policy.MITMHeld), and the lines used meanwhile leave it out
	// (config.Policy.MITMAgreed).
	To    string
	AskTo Ask
	// Rules are content rules besides those of the settings, which come
	// after them (nil: none). They apply whatever apps they name.
	Rules *inspect.Set
	// Exchange adds to what is said of each request on the connection, or
	// done with it (nil: nothing). Several requests may call it at once.
	// It must leave Options.Rules alone, which are read again for each message
	// of a WebSocket: Rules above is for more of them.
	Exchange func(*inspect.Options)
	// Began is told when the app accepted the certificate, and gives the
	// connection's number (inspect.Event.Conn).
	Began func() uint64
	// Ours reports whether Snake itself has ended Client, which then says
	// nothing about the app (nil: it does not).
	Ours func() bool

	// Dst is the address of the site. Seen: Snake saw the app look Name up
	// there. PolicyOf is the policy that takes connections to a site there by
	// its name, which was not known when Policy was found; nil: Policy. Only
	// Hidden reads them.
	Dst      string
	Seen     bool
	PolicyOf func(name string) int

	// offer is a key of Snake's that an app is to try again with if it did
	// hide a name.
	offer []tls.EncryptedClientHelloKey
	// Of a connection on which the app hid the name, with a key of Snake's
	// (Hidden): that key, and the site's own ECHConfigList. Snake's connection
	// hides the name too, or there is none.
	keys []tls.EncryptedClientHelloKey
	list []byte
}

func (r *Request) ours() bool { return r.Ours != nil && r.Ours() }

// toName reports whether a rule leads the connection to another name.
func (r *Request) toName() bool { return r.To != "" && net.ParseIP(r.To) == nil }

// errClientCert: the site asks who the app is, which only the app can say.
var errClientCert = errors.New(ReasonClientCert)

// errNoLater: the program has no way to open a connection anew.
var errNoLater = errors.New("the connection to the site has ended: send the request again")

// blockedText is what the app gets for a message a content rule blocked.
const blockedText = "Blocked by a content rule of Snake on this device.\n"

// Why connections are left alone or refused (Passed.Reason).
const (
	ReasonRefused     = "the app does not accept Snake's certificate"
	ReasonUnknown     = "the app does not know Snake's certificate"
	ReasonSilent      = "the app hung up several times: it seems not to accept Snake's certificate"
	ReasonClientCert  = "the site asks for a client certificate"
	ReasonNotVerified = "Snake could not verify the site"
	ReasonNotReached  = "Snake could not reach the site"
)

// noSiteText is what the app gets for a request that no fake: line answers
// when there is no connection to the site.
const noSiteText = "Snake could not open a verified connection to this site, and no fake: line answers this request.\n"

// errNoSite: only fake: lines can answer.
var errNoSite = errors.New("no connection to the site")

// errBlocked: see config.MITM.BlockRefused.
var errBlocked = errors.New("the app does not accept Snake's certificate, and its connections to this site are blocked")

// errNotLed: see namesOf.
var errNotLed = errors.New("the site to which the redirect: rule leads could not be reached under its name")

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
	// What fake: lines answer needs no site.
	fakes, always := c.rulesFor(r.Policy, r.App, r.Name).Fakes(r.Name)
	speaks := protoOf(r.ALPN) // what the app speaks without the site's choice
	if speaks == "" {
		fakes, always = false, false
	}
	if r.Up == nil && !fakes {
		return nil, false, nil
	}
	// alone leaves the connection alone, unless that shows the name. Without
	// Up the caller sees to that when it has opened the site.
	alone := func(up net.Conn, err error) (net.Conn, bool, error) {
		if err != nil || r.Up == nil || r.keys != nil || !m.Exposes(r.App, r.Name, r.ECH) {
			return up, false, err
		}
		if up != nil {
			up.Close()
		}
		r.Client.Close()
		return nil, true, ErrExposes
	}
	p, passed := m.passes(k, c.BlockRefused)
	bad := false // tried a moment ago
	if at := m.siteKey(c, k, r); at != k {
		if passed && p.site {
			passed = false // from before the settings changed
		}
		if s, failed := m.passes(at, true); failed && !passed {
			p, passed = s, true
		} else if failed && p.unknown && fakes && (always || !s.cert) {
			bad = s.brief // it can be offered the certificate without the site
		}
	}
	if passed && p.site && fakes && (always || !p.cert) {
		bad, passed = p.brief, false
	}
	if passed && (p.site || !c.BlockRefused) {
		m.passed.Add(1)
		return alone(r.Up, nil)
	}
	if passed && !p.unknown {
		m.refused.Add(1)
		if r.Up != nil {
			r.Up.Close()
		}
		r.Client.Close()
		return nil, true, errBlocked
	}
	// From here on the certificate is offered, also again. An app that
	// refused it, on another connection meanwhile perhaps, is not left alone
	// where that cannot be done.
	shut := func(c net.Conn) (net.Conn, bool, error) {
		m.refused.Add(1)
		if c != nil {
			c.Close()
		}
		r.Client.Close()
		return nil, true, errBlocked
	}
	if r.To == r.Name || !c.covers(r.Policy, r.App, r.Name) {
		r.To = ""
	}
	// not has the app get no connection: see namesOf.
	not := func(c net.Conn) (net.Conn, bool, error) {
		if c != nil {
			c.Close()
		}
		r.Client.Close()
		return nil, true, errNotLed
	}
	defer m.active.Add(-1)
	if m.active.Add(1) > m.most() {
		m.busy.Add(1)
		if r.toName() {
			return not(r.Up)
		}
		if m.blocks(k) {
			return shut(r.Up)
		}
		return alone(r.Up, nil)
	}

	// The site first: the app is only answered once it is known that the
	// site can be vouched for. Until then nothing was sent to the app, and
	// leaving the connection alone is still possible.
	// A name that the app says only because its keys were taken out was to be
	// hidden, whatever the settings are for the others.
	hide := !c.ECHAsSent || c.ECHOnly || m.Bare(r.App, r.Name)
	var site *tls.Conn
	as := ""
	switch {
	case r.Up == nil:
		err = errNoSite
	case always || bad:
		r.Up.Close()
		err = errNoSite
	default:
		site, as, up, err = m.connect(r, m.siteKey(c, k, r), c.ECHOnly, hide, fakes)
	}
	if err == errNotLed {
		return not(nil)
	}
	if site == nil && err != errNoSite {
		if m.blocks(k) {
			return shut(up)
		}
		return alone(up, err)
	}
	leaf, err := ca.Leaf(r.Name)
	if err != nil {
		m.fail("%s: making a certificate: %v", r.Name, err)
		if site == nil {
			r.Client.Close()
			return nil, true, err
		}
		site.Close()
		if r.toName() {
			return not(nil)
		}
		up, err = redial(r)
		if m.blocks(k) {
			return shut(up)
		}
		return alone(up, err)
	}
	hidden, proto := false, speaks
	if site != nil {
		hidden, proto = site.ConnectionState().ECHAccepted, site.ConnectionState().NegotiatedProtocol
	}
	conf := &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12, EncryptedClientHelloKeys: slices.Concat(r.keys, r.offer)}
	if proto != "" && len(r.ALPN) > 0 {
		conf.NextProtos = []string{proto} // the app speaks what the site chose
	}
	app := tls.Server(r.Client, conf)
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	err = app.HandshakeContext(ctx)
	cancel()
	if err != nil {
		if site != nil {
			site.Close()
		}
		r.Client.Close()
		m.fail("%s: %s did not accept the certificate: %v", r.Name, who(r.App), err)
		if m.ca.Load() != ca {
			return nil, true, errNotAccepted // of the one there is now it says nothing
		}
		if !passed {
			m.denied.Add(1)
		}
		if mitm.UnknownCA(err) {
			m.unknown(k, r.App, c.BlockRefused)
		} else if said(err) {
			m.letPass(k, pass{app: r.App, reason: ReasonRefused}, passFor)
		} else if !m.blocks(k) { // it stays what it is: the app only went away
			m.strike(k, r)
		}
		if passed {
			return shut(nil)
		}
		return nil, true, errNotAccepted
	}
	m.intercepted.Add(1)
	if hidden {
		m.hidden.Add(1)
	}
	conn := uint64(0)
	if r.Began != nil {
		conn = r.Began()
	}
	start := m.clock()
	// With content rules for this app and site, or requests looked at, the
	// connection is relayed as HTTP; otherwise as bytes.
	var sent int64
	var left bool // the app ended it: the site may also end one nobody used
	talks := func() {
		m.talk(k, 1)
		if m.ca.Load() == ca { // of an older one it says nothing about this one
			m.accepts(k)
			if m.Trusted != nil {
				go m.Trusted(r.App, ca)
			}
		}
	}
	rules := m.rulesOf(r)
	o := &open{app: r.App, policy: r.Policy, name: r.Name, alone: site == nil, fakes: r.Ended, led: as != ""}
	m.track(o, true)
	defer m.track(o, false)
	if proto == "" && (slices.Contains(r.ALPN, "http/1.1") || fakes && len(r.ALPN) == 0) {
		proto = "http/1.1" // the site does not say
	}
	var stopped atomic.Bool // by new settings
	cut := func() {         // both see a connection that was cut
		stopped.Store(true)
		app.NetConn().Close()
		if site != nil {
			site.NetConn().Close()
		}
	}
	var client, server mitm.AppConn = app, site
	said := false
	if proto == "" && len(r.ALPN) == 0 && site != nil {
		// Nobody said. It may wait here for long, so the settings that count
		// are those there are afterwards.
		m.begun(o, true, cut)
		var is bool
		if client, server, is, said = mitm.Sniff(app, site, talks); is {
			proto = "http/1.1"
		}
		if said {
			talks = nil
		}
		m.begun(o, true, nil)
	}
	look := site == nil || as != "" || rules() != nil || m.Hub.Looks()
	if (proto == "h2" || proto == "http/1.1") && look {
		h := m.http(r, o, rules, conn, proto, false)
		h.App, h.As, h.NoSite, h.Talks = client, as, noSiteText, talks
		if site != nil {
			h.Site = site
		}
		h.Began = func(stop func()) {
			if as != "" {
				// At once: a WebSocket would go on to a site that the
				// person no longer agrees to.
				end := stop
				stop = func() {
					end()
					app.NetConn().Close()
					site.NetConn().Close()
				}
			}
			m.begun(o, true, stop)
		}
		h.Reopen = func(ctx context.Context) (mitm.AppConn, error) { return m.reopen(ctx, r, proto, as, hide) }
		sent, left = h.Relay()
	} else {
		if proto == "h2" || proto == "http/1.1" || as != "" {
			m.begun(o, false, cut)
		}
		sent, left = mitm.Relay(client, server, talks)
	}
	left = left && !stopped.Load()
	if said {
		sent = max(sent, 1) // also when no request came of it
	}
	if sent > 0 {
		m.talk(k, -1)
	} else if left && m.clock().Sub(start) < silentWithin {
		m.strike(k, r)
	}
	return nil, true, nil
}

// rulesOf gives the content rules of now for a connection.
func (m *Proxy) rulesOf(r Request) func() *inspect.Set {
	return func() *inspect.Set { return r.Rules.With(m.cfg.Load().rulesFor(r.Policy, r.App, r.Name)) }
}

// http is what relays the connection r, noted as o, as HTTP. plain: it has no
// TLS.
func (m *Proxy) http(r Request, o *open, rules func() *inspect.Set, conn uint64, proto string, plain bool) *mitm.HTTP {
	way := wayOf(r)
	more := func(o *inspect.Options) {
		if o.Extensions, o.Plain = m.Extensions, plain; way != nil {
			o.Way = *way
		}
		if m.Started != nil {
			o.Started = func(name string, all []extension.Start) { m.Started(r.App, r.Name, name, all) }
		}
		if r.Exchange != nil {
			r.Exchange(o)
		}
	}
	h := &mitm.HTTP{Host: r.Name, Proto: proto, Plain: plain, Window: m.Window, Blocked: cmp.Or(m.Blocked, blockedText),
		Exchange: func() mitm.Exchange { return inspect.Begin(rules, &m.Hub, r.App, conn, r.Name, proto, more) },
		Switched: func(to string) {
			m.mu.Lock()
			o.to = to
			m.mu.Unlock()
			m.recheck(o) // the line may be gone by now
		}}
	if r.Elsewhere != nil {
		h.Elsewhere = func(ctx context.Context, name string, alpn []string) (*tls.Conn, error) {
			return m.elsewhere(ctx, r, name, alpn)
		}
	}
	return h
}

// protoOf is the protocol of HTTP that an app with these speaks when no site
// chooses; "": none that Snake can answer in.
func protoOf(alpn []string) string {
	for _, p := range []string{"h2", "http/1.1"} {
		if slices.Contains(alpn, p) {
			return p
		}
	}
	if len(alpn) == 0 {
		return "http/1.1"
	}
	return ""
}

func redial(r Request) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	return r.Redial(ctx)
}

// connect opens Snake's TLS connection to the site on r.Up. as is r.To when
// the site is that, "" when it is r.Name. Without one connect gives back a
// connection to join the app with, or errNoSite with fakes: the app is answered
// without the site, or errNotLed: the app gets no connection. hide: the site's
// name, where the site can do that (echOnly: else there is no connection).
func (m *Proxy) connect(r Request, k key, echOnly, hide, fakes bool) (site *tls.Conn, as string, up net.Conn, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	names := m.namesOf(r)
	// led: the server may be that of r.To, so the app is not left alone with it.
	led, gone := r.toName(), errNotLed
	if fakes {
		gone = errNoSite
	}
	raw := r.Up
	for i, name := range names {
		if i > 0 && !nextName(r, name, err) {
			break
		}
		if err != nil && (errors.Is(err, errClientCert) || ctx.Err() != nil) {
			break
		}
		ask := r.Ask
		if name != r.Name {
			ask, as = r.AskTo, name
		} else {
			as = ""
		}
		ech := r.list
		if r.keys == nil && hide {
			ech = m.echOf(ctx, ask, name)
		}
		if ech == nil && echOnly {
			continue
		}
		if raw == nil {
			if raw, err = r.Redial(ctx); err != nil {
				if fakes {
					err = errNoSite
				}
				return nil, "", nil, err
			}
		}
		one, done := ctx, context.CancelFunc(func() {})
		if i < len(names)-1 && name == r.Name {
			one, done = context.WithTimeout(ctx, firstTimeout)
		}
		site, err = m.handshake(one, r, name, ech, echOnly, raw)
		done()
		if err == nil {
			if r.To != "" {
				m.other(r, name)
			}
			return site, as, nil, nil
		}
		led = led && !(name == r.To && notNamed(err, r.To))
		raw = nil // used up
	}
	if err == nil {
		m.noECH.Add(1)
		if led && raw != nil {
			raw.Close()
		}
		if led {
			return nil, "", nil, gone
		}
		return nil, "", raw, nil
	}
	if r.ours() {
		return nil, "", nil, err // it says nothing about the site
	}
	if led {
		// Left alone the app would ask for its own name, and the same servers
		// may have that site too.
		m.siteErr.Add(1)
		if fakes { // not tried again at once
			m.letPass(k, pass{app: r.App, reason: ReasonNotVerified, site: true, brief: true}, fakeSiteFor)
		}
		m.fail("%s, to which a redirect: rule leads %s: %v", r.To, r.Name, err)
		return nil, "", nil, gone
	}
	if errors.Is(err, errClientCert) {
		m.letPass(k, pass{app: r.App, reason: ReasonClientCert, site: true, cert: true}, passFor)
		fakes = false // the site is left to the app, as without fake: lines
	} else {
		m.siteErr.Add(1)
		p, long := pass{app: r.App, reason: ReasonNotVerified, site: true}, badSiteFor
		if op := (*net.OpError)(nil); errors.As(err, &op) && op.Op != "remote error" && !op.Timeout() || errors.Is(err, io.EOF) {
			p.reason, long = ReasonNotReached, noSiteFor
		}
		if fakes {
			p.brief, long = true, fakeSiteFor
		}
		m.letPass(k, p, long)
	}
	m.fail("%s: %v", r.Name, err)
	if fakes {
		return nil, "", nil, errNoSite
	}
	up, err = redial(r)
	return nil, "", up, err
}

// handshake has the site on raw prove that it is name, once more on another
// connection where it turned ech down. After an error no connection is open.
func (m *Proxy) handshake(ctx context.Context, r Request, name string, ech []byte, echOnly bool, raw net.Conn) (*tls.Conn, error) {
	for first := true; ; first = false {
		conf := &tls.Config{ServerName: name, NextProtos: r.ALPN, RootCAs: m.Roots, MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return nil, errClientCert
			}}
		if ech != nil {
			conf.MinVersion = tls.VersionTLS13 // ECH needs it
			conf.EncryptedClientHelloConfigList = ech
		}
		site := tls.Client(mitm.Watch(raw), conf)
		err := site.HandshakeContext(ctx)
		if err == nil {
			return site, nil
		}
		err = mitm.Outer(site, ech != nil, err)
		raw.Close()
		var rej *tls.ECHRejectionError
		if !errors.As(err, &rej) || !first {
			return nil, err
		}
		// The site proved who it is and turned the configuration down:
		// with new keys, or because it no longer does ECH.
		if ech = nil; r.keys != nil {
			ech = rej.RetryConfigList // nil: not in clear instead
		} else if len(rej.RetryConfigList) > 0 {
			ech = rej.RetryConfigList
			m.echRetried.Add(1)
			m.ech.Put(name, ech, mitm.MinTTL, m.clock())
			m.told.Put(name, ech, mitm.MinTTL, m.clock())
		} else {
			m.ech.Put(name, nil, mitm.RejectedTTL, m.clock())
			m.told.Put(name, nil, mitm.RejectedTTL, m.clock())
		}
		if len(ech) == 0 && (echOnly || r.keys != nil) {
			return nil, err
		}
		if raw, err = r.Redial(ctx); err != nil {
			return nil, err
		}
	}
}

// namesOf are the names that a site is asked for. Where a redirect: rule leads
// to a name that comes first: the same servers can have both sites. An address
// is no name of a site, so that is asked for the one the app wants. The other
// one is for a server that has a certificate for that alone.
func (m *Proxy) namesOf(r Request) []string {
	if r.To == "" {
		return []string{r.Name}
	}
	names := []string{r.To, r.Name}
	if net.ParseIP(r.To) != nil {
		slices.Reverse(names)
	}
	if m.other(r, "") {
		slices.Reverse(names)
	}
	return names
}

// nextName reports whether name is asked for after the other one failed. The
// app's own, where a rule leads to another name, only of a server that proved
// not to be that one: else it could show the site that the rule leads away from.
func nextName(r Request, name string, err error) bool {
	return name != r.Name || !r.toName() || notNamed(err, r.To)
}

// notNamed reports whether err is that a certificate is for other names than
// this. One that is only not to be trusted tells nothing of them.
func notNamed(err error, name string) bool {
	var no *tls.CertificateVerificationError
	return errors.As(err, &no) && len(no.UnverifiedCertificates) > 0 && no.UnverifiedCertificates[0].VerifyHostname(name) != nil
}

// other reports whether the second name of namesOf was the right one lately,
// after noting that now was it.
func (m *Proxy) other(r Request, now string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := led{r.Name, r.To}
	second := now != "" && (now == r.Name) == (net.ParseIP(r.To) == nil)
	switch {
	case now == "":
	case !second:
		delete(m.led, k)
	case !m.clock().Before(m.led[k]):
		if m.led == nil || len(m.led) >= passMax {
			m.led = map[led]time.Time{}
		}
		m.led[k] = m.clock().Add(ledFor)
	}
	return m.clock().Before(m.led[k])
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

// accepts notes that an app accepted the certificate for a site.
func (m *Proxy) accepts(k key) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accepted == nil || len(m.accepted) >= passMax {
		m.accepted = map[key]bool{}
	}
	m.accepted[k.every()] = true
	for _, k := range [...]key{k, k.every()} {
		if m.pass[k].unknown {
			delete(m.pass, k)
		}
	}
}

// unknown notes that an app does not know the authority. That is so for all
// its sites, and leaving them all alone now spares the person an error for
// each: a browser lets nobody past it on a site with HSTS. An app that did
// accept the certificate elsewhere has more than one list of authorities,
// so only this site is left alone. So it is when the program is not known (iOS
// never tells, nor does the router's network): that would be all of them.
func (m *Proxy) unknown(k key, app config.App, block bool) {
	m.mu.Lock()
	accepted := m.accepted[k.every()]
	m.mu.Unlock()
	if !accepted && !block && (app.ID != "" || app.Path != "") {
		k = k.every()
	}
	m.letPass(k, pass{app: app, reason: ReasonUnknown, unknown: true}, passFor)
}

// strike counts a silent refusal. While another connection of the app to
// the site is in use, it is none: programs open some they never need.
func (m *Proxy) strike(k key, r Request) {
	if r.ours() {
		return
	}
	app := r.App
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
		m.letPass(k, pass{app: app, reason: ReasonSilent}, passFor)
	}
}

// open is an intercepted connection. A change of the settings ends those
// that it makes wrong: they can live for hours.
type open struct {
	app    config.App
	policy int
	name   string
	fakes  uint64 // Proxy.ended as it was when this began
	alone  bool   // without a connection to the site: only fake: lines answer
	led    bool   // asked for as Request.To
	to     string // the site that has it now, by a rewrite: line (WebSocket)
	http   bool   // relayed as HTTP: the rules of now apply to each request
	stop   func() // nil: it is not to be ended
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

// Ended counts the calls of EndFakes.
func (m *Proxy) Ended() uint64 { return m.ended.Load() }

// EndFakes ends the connections on which fake: lines may answer, once the
// requests under way are answered: Snake is paused.
func (m *Proxy) EndFakes() {
	m.ended.Add(1)
	c := m.cfg.Load()
	if c == nil {
		return
	}
	m.mu.Lock()
	all := slices.Collect(maps.Keys(m.open))
	m.mu.Unlock()
	c.later(func() { m.endFakes(c, all) })
}

func (m *Proxy) endFakes(c *settings, all []*open) {
	all = slices.DeleteFunc(all, func(o *open) bool { return !o.answers(c) })
	var stops []func()
	m.mu.Lock()
	for _, o := range all {
		if o.stop != nil {
			stops = append(stops, o.stop)
			o.stop = nil
		}
	}
	m.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
}

// answers reports whether fake: lines may answer on it.
func (o *open) answers(c *settings) bool {
	some, _ := c.rulesFor(o.policy, o.app, o.name).Fakes(o.name)
	return some || o.alone
}

// recheck ends a connection that is no longer to be intercepted, once its
// requests are answered, and at once one that rules are for now though it
// is relayed as bytes. (Of one that was led elsewhere as bytes, none knew
// that it is HTTP: rules do not end it.)
func (m *Proxy) recheck(o *open) {
	c := m.cfg.Load()
	wanted := c != nil && c.On && c.covers(o.policy, o.app, o.name)
	ruled := wanted && c.rulesFor(o.policy, o.app, o.name) != nil
	if o.alone && wanted {
		wanted, _ = c.rulesFor(o.policy, o.app, o.name).Fakes(o.name)
	}
	wanted = wanted && (o.fakes == m.ended.Load() || !o.answers(c))
	m.mu.Lock()
	to := o.to
	m.mu.Unlock()
	wanted = wanted && (to == "" || c.rulesFor(o.policy, o.app, o.name).LeadsTo(o.name, to))
	m.mu.Lock()
	stop := o.stop
	keep := wanted
	if !o.http && !o.led {
		keep = !ruled
	}
	if keep {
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
	c := m.cfg.Load()
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.pass[k]; ok && p.site && !old.site && now.Before(old.until) && c != nil && c.BlockRefused {
		return // the site's trouble does not open it to an app that is blocked
	}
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

// Status returns a snapshot.
func (m *Proxy) Status() Status {
	s := Status{Active: m.active.Load(), Intercepted: m.intercepted.Load(), Hidden: m.hidden.Load(), NoECH: m.noECH.Load(),
		SiteErr: m.siteErr.Load(), Busy: m.busy.Load(), Passed: m.passed.Load(), Refused: m.refused.Load(),
		QUICDropped: m.quicDropped.Load(), ECHRetried: m.echRetried.Load(), Denied: m.denied.Load(), List: []Passed{}}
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
	sites := map[key]int{}
	for k, p := range m.pass {
		if k.name == everySite && c != nil && c.BlockRefused {
			continue // it does not count
		}
		if k.way != "" {
			k.way = ""
			if old, ok := m.pass[k]; ok && now.Before(old.until) {
				continue // what the app itself did says more
			}
			if i, ok := sites[k]; ok { // one line for each site
				if now.Before(p.until) && p.until.After(s.List[i].Until) {
					s.List[i].Until, s.List[i].Reason = p.until, p.reason
				}
				continue
			}
			if now.Before(p.until) {
				sites[k] = len(s.List)
			}
		}
		if now.Before(p.until) {
			s.List = append(s.List, Passed{App: p.app, Name: k.name, Until: p.until, Reason: p.reason, Blocked: s.On && c.BlockRefused && !p.site})
		}
	}
	slices.SortFunc(s.List, func(a, b Passed) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.App.Device+a.App.ID+a.App.Path, b.App.Device+b.App.ID+b.App.Path)
	})
	if m.lastErr != "" {
		s.LastError, s.LastErrorAt = m.lastErr, m.lastAt.Format(time.RFC3339)
	}
	return s
}
