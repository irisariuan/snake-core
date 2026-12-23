package snakey

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/mistake"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// DialLimit is enough to try every protocol once, one after another: each
// gets 5 seconds, Krait 10.
const DialLimit = 40 * time.Second

// Options adjust how a tunnel is opened.
type Options struct {
	// Protect is called with each server address just before the tunnel
	// connects to it, so the caller can keep it out of the capture.
	Protect func(netip.Addr) error
	// Resolve looks a server name up outside the capture. If nil, the
	// system's resolver is used.
	Resolve func(ctx context.Context, host string) (netip.Addr, error)
	// ResolveAll, if set, is used in place of Resolve for the hosts Krait
	// asks (its meeting point, STUN servers): any of their addresses
	// will do, and on a network with IPv6 alone only some work.
	ResolveAll func(ctx context.Context, host string) ([]netip.Addr, error)
	// Control, if set, is called with every socket the tunnel opens,
	// before it connects: a mark (Linux) or a per-socket protect
	// (phones) keeps it out of the capture.
	Control func(network, address string, c syscall.RawConn) error
	// Bind, if set, takes the place of Protect and Control for Krait: it
	// keeps a socket out of the capture by itself, whatever address it
	// talks to (platform.ListenControl). Krait asks a meeting point and
	// STUN servers, at addresses other programs use too; a route for each
	// (Protect) would let those programs around the policies.
	Bind func(network, address string, c syscall.RawConn) error
	Logf func(format string, args ...any)
	// Once makes the tunnel carry one session only: when that session
	// ends, or the first dial fails, the tunnel stops instead of dialling
	// again (Done is closed). For a pass, which is good for one session.
	Once bool
	// OnInvite, if set, is called (from another goroutine) with the
	// tunnel's configuration text after it took its server's new invite
	// (another address, port, protocol or server key), so the caller can
	// save it. The tunnel uses it already, from its next connection.
	OnInvite func(conf string)
}

// Hold is how long a new connection waits for a tunnel that is
// reconnecting before it gives up. While it waits it goes nowhere, so
// nothing slips out beside the tunnel during a reconnect.
const Hold = 10 * time.Second

// Tunnel is a running snakey tunnel. It keeps itself connected: when a
// session ends it dials again, at once after Reconnect and with a
// growing pause otherwise.
type Tunnel struct {
	o Options

	dmu     sync.Mutex // guards conf, dialer and targets
	conf    *Conf
	dialer  *tunnel.Dialer
	targets []transport.Target
	cancel  context.CancelFunc
	done    chan struct{}
	kick    chan struct{}
	rx, tx  atomic.Uint64

	mu        sync.RWMutex
	stack     *stack
	params    tunnel.Params
	underlay  netip.Addr
	via       string
	connected time.Time
	up        chan struct{} // closed while connected; replaced when the session drops
	session   context.CancelFunc
	live      tunnel.Session // the session in use, for what it learns late (DNS)
	problem   string         // why the last dial failed; "" while connected
	local     netip.Addr     // the server's address on this network (SetLocal); tried first
	offline   bool           // no network: no dialling until SetOffline(false)
}

// stack is the in-memory network of one set of session parameters. It
// outlives a session whose successor gets the same addresses, so open
// connections survive a reconnect.
type stack struct {
	dev  tun.Device
	net  *netstack.Net
	out  chan *[]byte // packets the stack wants sent; the buffers are from pool
	pool sync.Pool    // *[]byte with room for one packet
	gone chan struct{}

	smu     sync.Mutex
	session <-chan struct{} // active session's Done channel; nil when detached
}

func (s *stack) setSession(done <-chan struct{}) {
	s.smu.Lock()
	s.session = done
	s.smu.Unlock()
}

func (s *stack) clearSession(done <-chan struct{}) {
	s.smu.Lock()
	if s.session == done {
		s.session = nil
	}
	s.smu.Unlock()
}

func (s *stack) sessionDone() <-chan struct{} {
	s.smu.Lock()
	done := s.session
	s.smu.Unlock()
	return done
}

// Open checks the configuration and makes the first try to connect
// before it returns. A tunnel that could not connect is returned all
// the same: it keeps trying, and Problem says what is wrong.
func Open(ctx context.Context, conf string, o Options) (*Tunnel, error) {
	c, err := Parse(conf)
	if err != nil {
		return nil, err
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	d, targets, err := c.Dialer()
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(context.Background())
	t := &Tunnel{o: o, conf: c, dialer: d, targets: targets, cancel: cancel,
		done: make(chan struct{}), kick: make(chan struct{}, 1), up: make(chan struct{})}
	t.setup(d, targets)

	// The first dial happens here, so the tunnel is usable when Open
	// returns. When it fails (the server's owner has not allowed this
	// device yet, or there is no network), the tunnel keeps trying and
	// Problem says why in the server's own words.
	var first *attached
	s, err := t.dial(ctx)
	if err == nil {
		first, err = t.attach(rctx, s)
	}
	if err != nil {
		t.o.Logf("not connected, trying again: %v", err)
		t.setProblem(err)
	}
	go t.run(rctx, first)
	return t, nil
}

// setup gives a dialer and its targets the tunnel's hooks.
func (t *Tunnel) setup(d *tunnel.Dialer, targets []transport.Target) {
	o := t.o
	for _, target := range targets {
		if target.Krait != nil {
			target.Krait.Control = o.Bind
		}
	}
	d.Protect = o.Protect
	d.Control = o.Control
	if o.Resolve != nil {
		d.Lookup = t.resolver(targets)
	}
	// The library logs through slog; its lines go to the tunnel's log.
	d.Log = slog.New(logHandler{o.Logf})
}

// resolver looks the names in targets up outside the capture.
func (t *Tunnel) resolver(targets []transport.Target) func(context.Context, string) ([]netip.Addr, error) {
	kraits := map[string]bool{}
	for _, target := range targets {
		if target.Krait != nil && t.o.ResolveAll != nil {
			for _, h := range target.Krait.Hosts() {
				kraits[h] = true
			}
		}
	}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		if kraits[host] {
			return t.o.ResolveAll(ctx, host)
		}
		a, err := t.o.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{a}, nil
	}
}

// dialing returns what the next dial uses.
func (t *Tunnel) dialing() (*tunnel.Dialer, []transport.Target) {
	t.dmu.Lock()
	defer t.dmu.Unlock()
	return t.dialer, t.targets
}

// Conf is the tunnel's configuration as it is now: the one it was
// opened with, or a newer one it took from its server's invite.
func (t *Tunnel) Conf() string {
	t.dmu.Lock()
	defer t.dmu.Unlock()
	return t.conf.Text()
}

// takeInvite brings the configuration up to the server's current invite
// (a session's Params.Invite). The session in use stays; the next dial
// uses the new configuration, and OnInvite is told.
func (t *Tunnel) takeInvite(line string) {
	if line == "" {
		return
	}
	text, err := t.withInvite(line)
	if err != nil {
		t.o.Logf("the server's new invite was not taken: %v", err)
	}
	if text == "" {
		return
	}
	t.o.Logf("took the server's new invite; the next connection uses it")
	if t.o.OnInvite != nil {
		go t.o.OnInvite(text)
	}
}

// withInvite changes the configuration to the invite and returns its text
// ("": it has nothing new).
func (t *Tunnel) withInvite(line string) (text string, err error) {
	defer mistake.Caught(t.o.Logf, "the server's new invite", &err)
	t.dmu.Lock()
	defer t.dmu.Unlock()
	next := *t.conf
	changed, err := next.ApplyInvite(line)
	if err != nil || !changed {
		return "", err
	}
	d, targets, err := next.Dialer()
	if err != nil {
		return "", err
	}
	t.setup(d, targets)
	// What the old dialer learned about server names still holds.
	for host, addrs := range t.dialer.Known() {
		d.Prime(host, addrs)
	}
	t.conf, t.dialer, t.targets = &next, d, targets
	return next.Text(), nil
}

// follow keeps the tunnel's view of a session current while the server
// changes it (routes, DNS, its invite), until the session ends.
func (t *Tunnel) follow(ctx context.Context, s tunnel.Session, w tunnel.Watchable) {
	var err error
	defer mistake.Caught(t.o.Logf, "what the server changed", &err)
	for {
		ch := w.Changed()
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
		p := s.Params()
		if old := t.setParams(s, p); p.Invite != old {
			t.takeInvite(p.Invite)
		}
	}
}

// setParams takes what the server changed in session s and returns the
// invite before it.
func (t *Tunnel) setParams(s tunnel.Session, p tunnel.Params) (invite string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	invite = t.params.Invite
	if t.live == s {
		// The addresses stay: a session whose addresses change
		// ends (tunnel.ErrParamsChanged), and the next one gets
		// a new stack.
		t.params.Routes, t.params.DNS, t.params.Invite = p.Routes, p.DNS, p.Invite
		t.o.Logf("the server changed the session: routes %v, dns %v", p.Routes, p.DNS)
	}
	return invite
}

func (t *Tunnel) setProblem(err error) {
	said := err.Error()
	// The server's inner TLS answers a device whose pin it does not
	// have with this alert (both transports), and nothing else does:
	// the server's own certificate is checked on this side.
	if strings.Contains(said, "remote") && strings.Contains(said, "bad certificate") {
		said = "the server does not know this device yet: its owner has to allow this device's pin"
	}
	said = explainCobra(explainMamba(said))
	t.mu.Lock()
	t.problem = said
	t.mu.Unlock()
}

// mambaSilent is how a Mamba handshake that got no answer ends: the
// server stays silent to anything it cannot authenticate, so a server
// without Mamba, one that does not have this device's Mamba key, and a
// network that drops UDP all look the same.
const mambaSilent = "mamba: context deadline exceeded"

// explainMamba says in words what a silent Mamba server can mean.
func explainMamba(said string) string {
	if !strings.Contains(said, mambaSilent) {
		return said
	}
	return strings.Replace(said, mambaSilent, "the server did not answer Mamba within 5 seconds. "+
		"Check that the server offers Mamba (on the router: Offer Mamba, UDP port 7443), "+
		"that this device's Mamba key is added next to its pin there, and that this network lets UDP through", 1)
}

// cobraSilent matches how a Cobra handshake that got no answer ends: like
// Mamba's server, Cobra's reads and ignores what it cannot authenticate.
var cobraSilent = regexp.MustCompile(`cobra: read tcp \S+: i/o timeout`)

// explainCobra says in words what a silent Cobra server can mean.
func explainCobra(said string) string {
	return cobraSilent.ReplaceAllLiteralString(said, "the server did not answer Cobra. "+
		"Check that the server offers Cobra (on the router: Offer Cobra, TCP port 7443) "+
		"and that this device's Mamba key is added next to its pin there (Cobra uses it too)")
}

// Problem says why the tunnel is not connected ("" when it is).
func (t *Tunnel) Problem() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.connected.IsZero() {
		return ""
	}
	if t.offline {
		return OfflineProblem
	}
	if t.problem == "" {
		return "connecting"
	}
	return t.problem
}

// OfflineProblem is what Problem says while the device has no network.
const OfflineProblem = "waiting for a network connection"

// SetOffline tells the tunnel whether the device has a network. Offline,
// it stops dialling (a session that is up is left alone: it may survive
// a short gap); back online, a tunnel that is not connected dials again
// at once.
func (t *Tunnel) SetOffline(off bool) {
	t.mu.Lock()
	was := t.offline
	t.offline = off
	down := t.connected.IsZero()
	t.mu.Unlock()
	if was && !off && down {
		select {
		case t.kick <- struct{}{}:
		default:
		}
	}
}

func (t *Tunnel) isOffline() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.offline
}

// LocalAttempt is how long each protocol gets at the server's address on
// this network (SetLocal) before the usual address is tried.
const LocalAttempt = 2 * time.Second

func (t *Tunnel) dial(ctx context.Context) (_ tunnel.Session, err error) {
	defer mistake.Caught(t.o.Logf, "dialling", &err)
	t.mu.RLock()
	local := t.local
	t.mu.RUnlock()
	dialer, targets := t.dialing()
	var lerr error
	if lt := localTargets(targets, local); len(lt) > 0 {
		s, err := transport.Dial(ctx, lt, dialer, LocalAttempt)
		if err == nil {
			return s, nil
		}
		t.o.Logf("not reachable at %v on this network, trying its usual address: %v", local, err)
		lerr = fmt.Errorf("at its address on this network %v: %w", local, err)
		if ctx.Err() != nil {
			return nil, lerr
		}
	}
	t.prime(ctx, dialer, targets)
	s, err := transport.Dial(ctx, targets, dialer, 0)
	if err != nil {
		// Say where it knocked: a name that still points to an old
		// address (a public IP that changed) looks like a silent server.
		if w := where(dialer, targets); w != "" {
			err = fmt.Errorf("%w (%s)", err, w)
		}
		if lerr != nil {
			err = errors.Join(err, lerr)
		}
	}
	return s, err
}

// redial dials for at most DialLimit. A kick (another network, another
// address on it, the machine woke up) ends the dial early, as it was made
// for what was before: kicked says that it is to be made again.
func (t *Tunnel) redial(ctx context.Context) (s tunnel.Session, kicked bool, err error) {
	select {
	case <-t.kick: // this dial is what it asked for
	default:
	}
	ctx, cancel := context.WithTimeout(ctx, DialLimit)
	defer cancel()
	dialled := make(chan struct{})
	got := make(chan bool)
	go func() {
		select {
		case <-t.kick:
			cancel()
			<-dialled
			got <- true
		case <-dialled:
			got <- false
		}
	}()
	s, err = t.dial(ctx)
	close(dialled)
	if kicked = <-got; kicked && err == nil {
		s.Close()
	}
	return s, kicked, err
}

// SetLocal gives the server's address on the network the device is on
// now (the router's LAN address, when this tunnel ends at the router the
// device is at), or the zero Addr when there is none. Dials try it first,
// so the tunnel does not depend on the public address or name, which may
// be stale or not reachable from inside. A tunnel that is not connected
// dials again at once.
func (t *Tunnel) SetLocal(a netip.Addr) {
	a = a.Unmap()
	t.mu.Lock()
	same := t.local == a
	t.local = a
	down := t.connected.IsZero()
	t.mu.Unlock()
	if same || !down {
		return
	}
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// Local returns what SetLocal set.
func (t *Tunnel) Local() netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.local
}

// localTargets returns the Viper, Mamba and Cobra targets with their host
// replaced by a, keeping ports (Boa's URL is left alone, and Krait finds a server on
// this network by itself). nil when a is
// not set.
func localTargets(targets []transport.Target, a netip.Addr) []transport.Target {
	if !a.IsValid() {
		return nil
	}
	var out []transport.Target
	for _, t := range targets {
		switch {
		case t.Fast != nil:
			host, port, err := net.SplitHostPort(t.Fast.Addr)
			if err != nil {
				continue
			}
			f := *t.Fast
			f.Addr = net.JoinHostPort(a.String(), port)
			if f.ServerName == "" {
				// The certificate is pinned; the name only goes in SNI
				// and the HTTP authority, which stay as configured.
				f.ServerName = host
			}
			out = append(out, transport.Target{Fast: &f})
		case t.Mamba != nil:
			_, port, err := net.SplitHostPort(t.Mamba.Addr)
			if err != nil {
				continue
			}
			m := *t.Mamba
			m.Addr = net.JoinHostPort(a.String(), port)
			out = append(out, transport.Target{Mamba: &m})
		case t.Cobra != nil:
			_, port, err := net.SplitHostPort(t.Cobra.Addr)
			if err != nil {
				continue
			}
			c := *t.Cobra
			c.Addr = net.JoinHostPort(a.String(), port)
			out = append(out, transport.Target{Cobra: &c})
		}
	}
	return out
}

// where says which address each server name was last found at.
func where(d *tunnel.Dialer, targets []transport.Target) string {
	known := d.Known()
	var parts []string
	for _, target := range targets {
		what := "server address "
		if target.Krait != nil {
			what = "helper address " // not the server's: see targetHosts
		}
		for _, host := range targetHosts(target) {
			if host == "" {
				continue
			}
			var s string
			if _, err := netip.ParseAddr(host); err == nil {
				s = what + host
			} else if addrs := known[host]; len(addrs) > 0 {
				s = fmt.Sprintf("%s was found at %v", host, addrs[0])
			} else {
				s = host + " was not found"
			}
			if !slices.Contains(parts, s) {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, "; ")
}

// targetHosts are the names a target's dial looks up: the server's, or
// for Krait those of the meeting point and the STUN servers.
func targetHosts(target transport.Target) []string {
	host := ""
	switch {
	case target.Fast != nil:
		host, _, _ = net.SplitHostPort(target.Fast.Addr)
	case target.Mamba != nil:
		host, _, _ = net.SplitHostPort(target.Mamba.Addr)
	case target.Cobra != nil:
		host, _, _ = net.SplitHostPort(target.Cobra.Addr)
	case target.WS != nil:
		if u, err := url.Parse(target.WS.URL); err == nil {
			host = u.Hostname()
		}
	case target.Krait != nil:
		return target.Krait.Hosts()
	}
	return []string{host}
}

// prime looks the servers' names up outside the capture and hands the
// answers to the library, which falls back on them when its own lookup
// (the system's resolver, which the capture may not serve while this
// tunnel is down) fails.
func (t *Tunnel) prime(ctx context.Context, d *tunnel.Dialer, targets []transport.Target) {
	if t.o.Resolve == nil {
		return
	}
	resolve := t.resolver(targets)
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, target := range targets {
		for _, host := range targetHosts(target) {
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			if _, err := netip.ParseAddr(host); err == nil {
				continue
			}
			wg.Go(func() {
				lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				if as, err := resolve(lctx, host); err == nil {
					d.Prime(host, as)
				}
			})
		}
	}
	wg.Wait()
}

// shortSession is how soon a session ends that is no sign of a working
// connection.
const shortSession = 10 * time.Second

// run carries sessions one after another until the tunnel is closed.
func (t *Tunnel) run(ctx context.Context, a *attached) {
	defer close(t.done)
	backoff := time.Second
	pause := time.Duration(0) // after a session that ended soon
	for {
		// a is nil when the first dial failed: straight to dialling.
		if a != nil {
			start := time.Now()
			err := t.carry(a)
			if ctx.Err() != nil {
				break
			}
			t.o.Logf("session ended: %v", err)
			t.setProblem(fmt.Errorf("the connection to the server ended: %w", err))
			if t.o.Once {
				break
			}
			lasted := time.Since(start)
			if lasted > time.Minute {
				backoff, pause = time.Second, 0
			} else if lasted < shortSession {
				// The first is followed at once. When it happens again and
				// again, two devices with the same key end each other's
				// sessions, or the server ends each one.
				select {
				case <-ctx.Done():
				case <-t.kick:
					pause = 0
				case <-time.After(pause):
				}
				pause = min(max(pause*2, time.Second), 30*time.Second)
			}
		} else {
			if t.o.Once {
				break
			}
			select {
			case <-ctx.Done():
			case <-t.kick:
			case <-time.After(backoff):
				backoff *= 2
			}
		}
		for a = nil; a == nil && ctx.Err() == nil; {
			if t.isOffline() {
				// No network: wait for it instead of trying.
				select {
				case <-ctx.Done():
				case <-t.kick:
					backoff = time.Second
				}
				continue
			}
			s, kicked, err := t.redial(ctx)
			if kicked {
				backoff = time.Second
				continue
			}
			if err == nil {
				if a, err = t.attach(ctx, s); err == nil {
					break
				}
			}
			t.o.Logf("reconnect failed, next try in %v: %v", backoff, err)
			t.setProblem(err)
			select {
			case <-ctx.Done():
			case <-t.kick:
				backoff = time.Second
			case <-time.After(backoff):
				backoff = min(backoff*2, 30*time.Second)
			}
		}
		if a == nil {
			break
		}
	}
	t.mu.Lock()
	t.markDown()
	t.dropStack()
	t.mu.Unlock()
}

// attached is a session joined to the network stack.
type attached struct {
	s      tunnel.Session
	st     *stack
	ctx    context.Context
	cancel context.CancelFunc
}

// attach joins a new session to the network stack and marks the tunnel
// connected.
func (t *Tunnel) attach(ctx context.Context, s tunnel.Session) (_ *attached, err error) {
	defer func() {
		if err == mistake.Err {
			t.mu.Lock()
			if t.session != nil {
				t.session() // the stack drops what it wants sent again
			}
			t.markDown()
			if t.stack != nil {
				t.stack.setSession(nil)
			}
			t.mu.Unlock()
			s.Close()
		}
	}()
	defer mistake.Caught(t.o.Logf, "a new session", &err)
	p := s.Params()
	if len(p.Addresses) == 0 {
		s.Close()
		return nil, errors.New("the server assigned no address")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stack == nil || !sameNetwork(t.params, p) {
		t.dropStack()
		st, err := newStack(p)
		if err != nil {
			s.Close()
			return nil, err
		}
		t.stack = st
	}
	sctx, cancel := context.WithCancel(ctx)
	t.stack.setSession(sctx.Done())
	t.params, t.underlay, t.via = p, s.Underlay(), s.Transport()
	t.connected = time.Now()
	t.session = cancel
	t.live = s
	t.problem = ""
	close(t.up)
	t.o.Logf("connected over %s to %s: addresses %v, routes %v, dns %v, mtu %d", s.Transport(), s.Peer(), p.Addresses, p.Routes, p.DNS, p.MTU)
	if w, ok := s.(tunnel.Watchable); ok {
		go t.follow(sctx, s, w)
	}
	go t.takeInvite(p.Invite)
	return &attached{s: s, st: t.stack, ctx: sctx, cancel: cancel}, nil
}

// carry runs one attached session until it ends.
func (t *Tunnel) carry(a *attached) error {
	defer func() {
		a.cancel()
		a.st.clearSession(a.ctx.Done())
	}()
	err := tunnel.Pump(a.ctx, &view{t: t, st: a.st, ctx: a.ctx}, a.s)
	t.mu.Lock()
	// Only if this is still the session in use: Reconnect may have
	// marked it down already.
	if a.ctx.Err() == nil || !t.connected.IsZero() {
		t.markDown()
	}
	t.mu.Unlock()
	return err
}

// markDown marks the session as gone. The caller holds mu.
func (t *Tunnel) markDown() {
	if !t.connected.IsZero() {
		t.connected = time.Time{}
		t.up = make(chan struct{})
		t.session = nil
		t.live = nil
	}
}

// dropStack closes the network stack. The caller holds mu.
func (t *Tunnel) dropStack() {
	if t.stack != nil {
		t.stack.dev.Close()
		t.stack = nil
	}
}

func sameNetwork(a, b tunnel.Params) bool {
	return slices.Equal(a.Addresses, b.Addresses) && mtuOf(a) == mtuOf(b)
}

func mtuOf(p tunnel.Params) int {
	if p.MTU <= 0 {
		return tunnel.DefaultMTU
	}
	return p.MTU
}

func newStack(p tunnel.Params) (*stack, error) {
	var local []netip.Addr
	for _, a := range p.Addresses {
		local = append(local, a.Addr())
	}
	mtu := mtuOf(p)
	dev, nst, err := netstack.CreateNetTUN(local, nil, mtu)
	if err != nil {
		return nil, err
	}
	st := &stack{dev: dev, net: nst, out: make(chan *[]byte, max(tunnel.QueueLen, 1024)), gone: make(chan struct{})}
	st.pool.New = func() any { b := make([]byte, mtu+64); return &b }
	// One reader for the stack's whole life: sessions come and go, and
	// a reader per session would take a packet with it when it ends.
	go func() {
		defer close(st.gone)
		bufs := make([][]byte, 1)
		sizes := []int{0}
		for {
			// The stack's packet is read straight into the buffer
			// that travels to the session: no copy in between.
			bp := st.pool.Get().(*[]byte)
			bufs[0] = (*bp)[:cap(*bp)]
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			if n != 1 || sizes[0] == 0 {
				st.pool.Put(bp)
				continue
			}
			*bp = bufs[0][:sizes[0]]
			// While a session is attached, apply backpressure to netstack
			// instead of dropping packets under burst load. While detached
			// (reconnecting), drop as a dead link would.
			done := st.sessionDone()
			if done == nil {
				st.pool.Put(bp)
				continue
			}
			select {
			case st.out <- bp:
			case <-done:
				st.pool.Put(bp)
			}
		}
	}()
	return st, nil
}

// view is the stack as one session's packet device.
type view struct {
	t   *Tunnel
	st  *stack
	ctx context.Context
}

func (v *view) Read(b []byte) (int, error) {
	if v.ctx.Err() != nil {
		return 0, io.EOF
	}
	select {
	case bp := <-v.st.out:
		return v.take(b, bp), nil
	case <-v.st.gone:
		return 0, io.EOF
	case <-v.ctx.Done():
		return 0, io.EOF
	}
}

// take copies a packet of the stack into b and gives its buffer back.
func (v *view) take(b []byte, bp *[]byte) int {
	n := copy(b, *bp)
	v.t.tx.Add(uint64(len(*bp)))
	v.st.pool.Put(bp)
	return n
}

// ReadBatch waits for one packet and takes every packet that is waiting
// with it (tunnel.BatchDevice), so that a transport that sends batches
// makes one system call for all of them.
func (v *view) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	n, err := v.Read(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	for n = 1; n < len(bufs); n++ {
		// A session that has ended takes no more than the packet it
		// already has: the rest is for the session after it.
		if v.ctx.Err() != nil {
			return n, nil
		}
		select {
		case bp := <-v.st.out:
			sizes[n] = v.take(bufs[n], bp)
		default:
			return n, nil
		}
	}
	return n, nil
}

// ipPacket says whether b starts like an IPv4 or IPv6 packet. The stack
// fails a write of anything else (and with it the rest of a batch), and
// a failed write ends the session: such a packet is skipped instead.
func ipPacket(b []byte) bool {
	return len(b) > 0 && (b[0]>>4 == 4 || b[0]>>4 == 6)
}

// Write gives the stack a packet from the session. The stack copies
// what it is given (netstack makes its packet buffer with
// buffer.MakeWithData), so b is the caller's again afterwards. Write
// may be called by two goroutines at once (tunnel.Pump: the packets of
// the session, and the ICMP answer to a packet that was too large).
func (v *view) Write(b []byte) (int, error) {
	if !ipPacket(b) {
		return len(b), nil
	}
	v.t.rx.Add(uint64(len(b)))
	if _, err := v.st.dev.Write([][]byte{b}, 0); err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteBatch gives the stack the packets in order (tunnel.BatchDevice).
// It may overwrite entries of pkts: the packets it skips are dropped
// from the front part of the slice, which is what the stack gets.
func (v *view) WriteBatch(pkts [][]byte) error {
	total, n := 0, 0
	for _, p := range pkts {
		if ipPacket(p) {
			pkts[n] = p
			n++
			total += len(p)
		}
	}
	if n == 0 {
		return nil
	}
	v.t.rx.Add(uint64(total))
	_, err := v.st.dev.Write(pkts[:n], 0)
	return err
}

func (v *view) Close() error { return nil }

// Done is closed once the tunnel has stopped: after Close, or with Once
// when its one session ended.
func (t *Tunnel) Done() <-chan struct{} { return t.done }

// Close ends the tunnel.
func (t *Tunnel) Close() {
	t.cancel()
	<-t.done
}

// Reconnect drops the session and connects again at once. Used after
// the machine woke up or changed network, instead of waiting for the
// session to notice that it is dead.
func (t *Tunnel) Reconnect() {
	t.mu.Lock()
	if t.session != nil {
		t.session()
	}
	t.markDown()
	t.mu.Unlock()
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// Protocol names the snake the connected session uses ("Mamba",
// "Viper" or "Boa"); "" while not connected.
func (t *Tunnel) Protocol() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.live == nil || t.connected.IsZero() {
		return ""
	}
	return transport.ProtocolName(t.live.Transport())
}

// DialContext opens a connection through the tunnel. network is tcp,
// tcp4, tcp6, udp, udp4 or udp6; address is an IP address and port.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	st, err := t.waitUp(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	if !t.Has(ap.Addr()) {
		return nil, fmt.Errorf("dial %s: the server does not carry that address", address)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return st.net.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return st.net.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return nil, fmt.Errorf("dial %s: unsupported network %s", address, network)
}

// waitUp returns the network stack of the connected session, waiting up
// to Hold for a reconnect to finish.
func (t *Tunnel) waitUp(ctx context.Context) (*stack, error) {
	deadline := time.NewTimer(Hold)
	defer deadline.Stop()
	for {
		t.mu.RLock()
		st, up, on := t.stack, t.up, !t.connected.IsZero()
		t.mu.RUnlock()
		if on && st != nil {
			return st, nil
		}
		select {
		case <-up:
		case <-t.done:
			return nil, errors.New("the tunnel stopped")
		case <-deadline.C:
			return nil, errors.New("the tunnel is reconnecting")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Has reports whether the tunnel can carry traffic to dst. Unlike a
// WireGuard or OpenVPN server, a snakey server refuses packets to
// addresses outside the routes it announced (RFC 9484 routes), so those
// decide, together with the address families the device was given.
func (t *Tunnel) Has(dst netip.Addr) bool {
	dst = dst.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	family := false
	for _, a := range t.params.Addresses {
		family = family || a.Addr().Unmap().Is4() == dst.Is4()
	}
	if !family {
		return false
	}
	for _, r := range t.params.Routes {
		if r.Contains(dst) {
			return true
		}
	}
	return false
}

// WhyNot says why Has refuses dst, for the activity list ("" when it
// does not, or when the reason is the plain one: no address of that
// family).
func (t *Tunnel) WhyNot(dst netip.Addr) string {
	dst = dst.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.params.Addresses) == 0 {
		// Never connected: there is nothing to judge the address by.
		if t.problem != "" {
			return "is not connected: " + t.problem
		}
		return "is not connected"
	}
	for _, a := range t.params.Addresses {
		if a.Addr().Unmap().Is4() != dst.Is4() {
			continue
		}
		for _, r := range t.params.Routes {
			if r.Contains(dst) {
				return ""
			}
		}
		return "does not carry " + dst.String() + " (the server's routes leave it out)"
	}
	return ""
}

// NeverUp reports whether the tunnel had no session yet: what Has and
// DNS say then is nothing about the server.
func (t *Tunnel) NeverUp() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.params.Addresses) == 0
}

// DNS lists the resolvers the server announced. Over quic they arrive
// a moment after the session is up, so the session is asked each time.
func (t *Tunnel) DNS() []netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.live != nil {
		return t.live.Params().DNS
	}
	return slices.Clone(t.params.DNS)
}

// Routes lists the networks the server carries.
func (t *Tunnel) Routes() []netip.Prefix {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return slices.Clone(t.params.Routes)
}

// Stats are a tunnel's counters.
type Stats struct {
	Connected time.Time // zero: not connected now
	Transport string    // "quic" or "ws"
	Rx, Tx    uint64    // bytes of tunnelled packets
}

func (t *Tunnel) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return Stats{Connected: t.connected, Transport: t.via, Rx: t.rx.Load(), Tx: t.tx.Load()}
}

// logHandler sends the library's log lines to a printf-style logger.
type logHandler struct {
	logf func(string, ...any)
}

func (h logHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }

func (h logHandler) Handle(_ context.Context, r slog.Record) error {
	line := r.Message
	r.Attrs(func(a slog.Attr) bool {
		line += " " + a.Key + "=" + a.Value.String()
		return true
	})
	h.logf("%s", line)
	return nil
}

func (h logHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h logHandler) WithGroup(string) slog.Handler      { return h }
