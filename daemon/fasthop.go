package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
)

// Fast hop. A snakey server can pass its devices' traffic on to another
// one, and that one to the next. Such a chain is slow, as every packet makes
// each step. So the device asks its server for a pass for the last server
// (package pass of snakey-protocol: each server asks the next one), and
// connects to that one itself. Routers' snakey tunnels get this through
// router.PassRequest.Hops; for a snakey tunnel of the device it is a setting
// (config.Tunnel.FastHop), since the last server then sees the device's own
// address.
//
// New connections use the session with the last server while it is up, and
// the tunnel itself before and after that, and for what a server on the way
// keeps to itself. Both come out at the same place.

const maxHops = pass.MaxHops

// ownPass is where the passes of a fast hop tunnel come from.
type ownPass struct {
	tun *snakey.Tunnel
	// id are keys for this tunnel alone, new at each start of the helper.
	// With the device's keys for routers' passes, a server at the end of
	// both ways would let the two sessions end each other.
	id     *snakey.Identity
	client *pass.Client // the one that answered; used by one goroutine
	// passthrough is the tunnel's own setting (snakey.Conf).
	passthrough bool
}

// lastingNo is a refusal that stays until someone changes a server.
type lastingNo string

func (n lastingNo) Error() string { return string(n) }

const oldServer = lastingNo("the tunnel's server is an older version, which knows no fast hop")

// fastIdentity returns the keys for a tunnel's fast hop. They stay the same
// when the tunnel opens again, so its new pass takes the old one's place.
func (d *Daemon) fastIdentity(tunnel string) (*snakey.Identity, error) {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	if id := d.direct.fast[tunnel]; id != nil {
		return id, nil
	}
	id, err := snakey.NewIdentity("fast hop")
	if err != nil {
		return nil, err
	}
	if d.direct.fast == nil {
		d.direct.fast = map[string]*snakey.Identity{}
	}
	d.direct.fast[tunnel] = id
	return id, nil
}

func (s directSpec) identity(d *Daemon) (*snakey.Identity, error) {
	if s.own != nil {
		return s.own.id, nil
	}
	return d.passIdentity()
}

// ask gets a pass from the router, or from the tunnel's own server.
func (s directSpec) ask(ctx context.Context, id *snakey.Identity, hops int) (router.Pass, error) {
	if s.own == nil {
		p, err := s.client.Pass(ctx, router.PassRequest{Policy: s.policy.ID, Name: id.Name, Pin: id.Pin, MambaKey: id.MambaPub, Hops: hops}, s.router)
		if err != nil {
			err = fmt.Errorf("asking the router for a pass: %w", err)
		}
		return p, err
	}
	err := errors.New("the tunnel is not connected")
	for _, c := range s.own.tun.PassClients() {
		var is pass.Issued
		is, err = c.Issue(ctx, pass.Request{Name: id.Name, Pin: id.Pin, MambaKey: id.MambaPub, Hops: hops, NotHere: true})
		var no *pass.Refusal
		switch {
		case errors.As(err, &no) && no.End != "":
			return router.Pass{}, noPass(no.End)
		case errors.As(err, &no) && no.Status == 404:
			return router.Pass{}, oldServer
		case errors.As(err, &no) && no.Status == 403:
			return router.Pass{}, lastingNo("passes are off for this device at the tunnel's server")
		case errors.As(err, &no):
			return router.Pass{}, fmt.Errorf("asking the tunnel's server for a pass: %w", err)
		case err != nil:
			continue // perhaps not the server's address
		case is.Token == "":
			// It did not look at Hops, and made a pass for itself.
			c.Cancel(ctx, is.ID)
			return router.Pass{}, oldServer
		}
		s.own.client = c
		lease := min(max(is.LeaseSeconds, 30), 600) // from a server further on
		return router.Pass{Token: is.Token, ID: is.ID, HeartbeatSeconds: max(lease/3, 20), TimeoutSeconds: lease, End: is.End}, nil
	}
	return router.Pass{}, fmt.Errorf("asking the tunnel's server for a pass: %w", err)
}

func (s directSpec) renew(ctx context.Context, id string) (alive bool, err error) {
	var ids []string
	if s.own != nil {
		ids, err = s.own.client.Renew(ctx, []string{id})
	} else {
		ids, err = s.client.Heartbeat(ctx, []string{id})
	}
	return slices.Contains(ids, id), err
}

func (s directSpec) giveBack(ctx context.Context, id string) {
	if s.own != nil {
		s.own.client.Cancel(ctx, id)
		return
	}
	s.client.CancelPass(ctx, id)
}

// noPass says why no server further on gives a pass.
func noPass(w pass.Why) error {
	switch w {
	case pass.WhyLast:
		return lastingNo("the tunnel's server passes nothing on to another server")
	case pass.WhyRefused:
		return lastingNo("passes are off for the tunnel's server at the next one")
	case pass.WhyMixed:
		return lastingNo("the tunnel's server sends traffic different ways by its own rules")
	case pass.WhyOther:
		return lastingNo("the tunnel's server passes traffic on through a tunnel of another kind")
	case pass.WhyDown:
		return errors.New("the tunnel's server has no connection to the next server")
	case pass.WhyUnknown:
		return errors.New("the server after the tunnel's server does not answer")
	case pass.WhyFull:
		return errors.New("there is no room for another pass at the servers further on")
	}
	return errors.New("the tunnel's server gives no pass for a server further on")
}

// passLoopback lets tests run the servers on this computer.
var passLoopback = false

// passAddress refuses an address in a pass that this device needs inside its
// tunnels: a server's address goes past them for every program (on systems
// with a route for it), and the one in a pass comes from a server further on.
func (d *Daemon) passAddress(a netip.Addr) error {
	a = a.Unmap()
	if a.IsLoopback() && passLoopback {
		return nil
	}
	d.mu.Lock()
	cfg, tuns := d.cfg, make([]running, 0, len(d.tunnels))
	for _, t := range d.tunnels {
		tuns = append(tuns, t)
	}
	d.mu.Unlock()
	bad := !a.IsGlobalUnicast() || a == tunnelDNS || a == tunnelResolver || config.IsCapture(a)
	if r, ok := d.sys.(platform.ResolverSource); ok {
		// Lookups sent to them are caught on this device.
		bad = bad || slices.Contains(r.Resolvers(), a)
	}
	for _, t := range tuns {
		bad = bad || slices.Contains(t.DNS(), a)
	}
	for _, p := range cfg.Policies {
		for _, w := range cfg.Ways(p) {
			s, err := netip.ParseAddr(w.Leak.DNSServer)
			bad = bad || err == nil && s.Unmap() == a
		}
	}
	if bad {
		return fmt.Errorf("%s cannot be a server's address", a)
	}
	return nil
}

// openFast starts the fast hop of a snakey tunnel.
func (d *Daemon) openFast(t config.Tunnel, tun *snakey.Tunnel) (*directPath, error) {
	id, err := d.fastIdentity(t.ID)
	if err != nil {
		return nil, err
	}
	passthrough := false
	if c, err := snakey.Parse(t.Conf); err == nil {
		passthrough = c.Passthrough
	}
	name := t.Name
	if name == "" {
		name = t.ID
	}
	return d.startDirect([]directSpec{{policy: router.Policy{Name: name}, own: &ownPass{tun: tun, id: id, passthrough: passthrough}}}), nil
}

// fastHead is how long a connection over the direct session has before the
// tunnel itself is tried as well.
// fastRest is how long new connections leave the session alone after it lost
// that race without an answer: it may be dead, and nobody noticed yet.
// fastClose is how long a tunnel that closes waits for it.
var (
	fastHead  = time.Second
	fastRest  = 30 * time.Second
	fastClose = time.Second
)

// DialContext implements engine.Tunnel: over the fast hop session while
// there is one.
func (t snakeyTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if t.fast == nil || err != nil || !t.fast.Has(ap.Addr()) || t.fast.isSlow() {
		return t.Tunnel.DialContext(ctx, network, address)
	}
	if len(network) < 3 || network[:3] != "tcp" {
		if c, err := t.fast.DialContext(ctx, network, address); err == nil {
			return c, nil
		}
		return t.Tunnel.DialContext(ctx, network, address)
	}
	type result struct {
		c     net.Conn
		err   error
		chain bool
	}
	ctx, cancel := context.WithCancel(ctx)
	out := make(chan result)
	dial := func(f func(context.Context, string, string) (net.Conn, error), chain bool) {
		c, err := f(ctx, network, address)
		select {
		case out <- result{c, err, chain}:
		case <-ctx.Done():
			if err == nil {
				c.Close()
			}
		}
	}
	defer cancel() // the other way gives up, or closes what it got
	go dial(t.fast.DialContext, false)
	head := time.NewTimer(fastHead)
	defer head.Stop()
	wait, chain, failed := head.C, false, false
	for {
		start := false
		select {
		case r := <-out:
			if r.err == nil && r.chain && !failed {
				t.fast.lag()
			}
			if r.err == nil || failed {
				return r.c, r.err
			}
			// The first of two failed: wait for the other.
			start, wait, failed = !chain, nil, true
		case <-wait:
			start = true
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if start {
			chain = true
			go dial(t.Tunnel.DialContext, true)
		}
	}
}

func (t snakeyTunnel) Close() {
	if t.fast != nil {
		t.fast.stop()
		// It gives its pass back through the tunnel. Not long: the caller
		// can hold a lock that it waits for.
		select {
		case <-t.fast.done:
		case <-time.After(fastClose):
		}
	}
	t.Tunnel.Close()
}

func (t snakeyTunnel) refresh() {
	t.Reconnect()
	if t.fast != nil {
		t.fast.moved()
	}
}

func (t snakeyTunnel) setOffline(off bool) {
	t.SetOffline(off)
	if t.fast != nil {
		t.fast.setOffline(off)
	}
}

func (t snakeyTunnel) counters() (uint64, uint64, time.Time) {
	st := t.Stats()
	if t.fast != nil {
		rx, tx := t.fast.counted()
		st.Rx, st.Tx = st.Rx+rx, st.Tx+tx
		if s := t.straight(); s != nil && st.Connected.IsZero() {
			st.Connected = s.Stats().Connected
		}
	}
	return st.Rx, st.Tx, st.Connected
}

// Problem is the tunnel's, but none while the fast hop session carries its
// connections without the first server.
func (t snakeyTunnel) Problem() string {
	p := t.Tunnel.Problem()
	if p != "" && p != snakey.OfflineProblem && t.straight() != nil {
		return ""
	}
	return p
}

// straight is the fast hop session, if new connections take it.
func (t snakeyTunnel) straight() *snakey.Tunnel {
	if t.fast == nil || t.fast.isSlow() {
		return nil
	}
	return t.fast.current()
}

// setOffline stops asking for passes while the device has no network.
func (p *directPath) setOffline(off bool) {
	p.mu.Lock()
	if off && !p.idle {
		p.moves++
	}
	p.idle = off
	p.mu.Unlock()
	p.retry()
}

// moved is for another network: the session connects again with the same
// pass, or with one for the last server, when that could not be reached
// before.
func (p *directPath) moved() {
	p.mu.Lock()
	p.anew, p.hops = p.fell, maxHops
	p.moves++
	t := p.tun
	p.mu.Unlock()
	if t != nil {
		// Not here: the caller holds locks that the session may wait for.
		go t.Close()
	}
	p.retry()
}

// lag and isSlow: see fastRest.
func (p *directPath) lag() {
	p.mu.Lock()
	p.slow = time.Now().Add(fastRest)
	p.mu.Unlock()
}

func (p *directPath) isSlow() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.slow)
}

// look is for someone who looks at the path: what waits after a failure
// tries again, if that was not just now.
func (p *directPath) look() {
	p.mu.Lock()
	due := time.Since(p.tried) > 10*time.Second
	p.mu.Unlock()
	if due {
		p.retry()
	}
}

func (p *directPath) counted() (rx, tx uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rx, tx = p.rx, p.tx
	if p.tun != nil {
		st := p.tun.Stats()
		rx, tx = rx+st.Rx, tx+st.Tx
	}
	return rx, tx
}
