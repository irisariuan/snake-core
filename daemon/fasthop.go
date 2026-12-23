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

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/router"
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
}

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
			return router.Pass{}, errors.New(noPass(no.End))
		case errors.As(err, &no) && no.Status == 404:
			return router.Pass{}, errors.New("the tunnel's server is an older version, which knows no fast hop")
		case errors.As(err, &no) && no.Status == 403:
			return router.Pass{}, errors.New("passes are off for this device at the tunnel's server")
		case errors.As(err, &no):
			return router.Pass{}, fmt.Errorf("asking the tunnel's server for a pass: %w", err)
		case err != nil:
			continue // perhaps not the server's address
		case is.Token == "":
			// It did not look at Hops, and made a pass for itself.
			c.Cancel(ctx, is.ID)
			return router.Pass{}, errors.New("the tunnel's server is an older version, which knows no fast hop")
		}
		s.own.client = c
		lease := min(max(is.LeaseSeconds, 30), 600) // from a server further on
		return router.Pass{Token: is.Token, ID: is.ID, HeartbeatSeconds: lease / 5, TimeoutSeconds: lease, End: is.End}, nil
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
func noPass(w pass.Why) string {
	switch w {
	case pass.WhyLast:
		return "the tunnel's server passes nothing on to another server"
	case pass.WhyRefused:
		return "passes are off for the tunnel's server at the next one"
	}
	return whyText(w)
}

// passAddress refuses an address in a pass that this device needs inside its
// tunnels: a server's address goes past them for every program (on systems
// with a route for it), and the one in a pass comes from a server further on.
func (d *Daemon) passAddress(a netip.Addr) error {
	a = a.Unmap()
	if a.IsLoopback() {
		return nil // never routed
	}
	d.mu.Lock()
	cfg, tuns := d.cfg, make([]running, 0, len(d.tunnels))
	for _, t := range d.tunnels {
		tuns = append(tuns, t)
	}
	d.mu.Unlock()
	bad := !a.IsGlobalUnicast() || a == tunnelDNS || a == tunnelResolver
	for _, t := range tuns {
		bad = bad || slices.Contains(t.DNS(), a)
	}
	for _, p := range cfg.Policies {
		s, err := netip.ParseAddr(cfg.Effective(p).Leak.DNSServer)
		bad = bad || err == nil && s.Unmap() == a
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
	name := t.Name
	if name == "" {
		name = t.ID
	}
	return d.startDirect([]directSpec{{policy: router.Policy{Name: name}, own: &ownPass{tun: tun, id: id}}}), nil
}

// fastHead is how long a connection over the direct session has before the
// tunnel itself is tried as well.
var fastHead = time.Second

// DialContext implements engine.Tunnel: over the fast hop session while
// there is one.
func (t snakeyTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if t.fast == nil || err != nil || !t.fast.Has(ap.Addr()) {
		return t.Tunnel.DialContext(ctx, network, address)
	}
	if len(network) < 3 || network[:3] != "tcp" {
		if c, err := t.fast.DialContext(ctx, network, address); err == nil {
			return c, nil
		}
		return t.Tunnel.DialContext(ctx, network, address)
	}
	type result struct {
		c   net.Conn
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	out := make(chan result)
	dial := func(f func(context.Context, string, string) (net.Conn, error)) {
		c, err := f(ctx, network, address)
		select {
		case out <- result{c, err}:
		case <-ctx.Done():
			if err == nil {
				c.Close()
			}
		}
	}
	defer cancel() // the other way gives up, or closes what it got
	go dial(t.fast.DialContext)
	head := time.NewTimer(fastHead)
	defer head.Stop()
	wait, chain := head.C, false
	for {
		start := false
		select {
		case r := <-out:
			if r.err == nil || chain && wait == nil {
				return r.c, r.err
			}
			// The first of two failed: wait for the other.
			start, wait = !chain, nil
		case <-wait:
			start = true
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if start {
			chain = true
			go dial(t.Tunnel.DialContext)
		}
	}
}

func (t snakeyTunnel) Close() {
	if t.fast != nil {
		t.fast.stop()
	}
	t.Tunnel.Close()
}

func (t snakeyTunnel) refresh() {
	t.Reconnect()
	if t.fast != nil {
		if s := t.fast.current(); s != nil {
			// It connects again with the same pass. Not here: the caller
			// holds locks that the session may wait for.
			go s.Close()
		}
		t.fast.retry()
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
		return st.Rx + rx, st.Tx + tx, st.Connected
	}
	return st.Rx, st.Tx, st.Connected
}

// setOffline stops asking for passes while the device has no network.
func (p *directPath) setOffline(off bool) {
	p.mu.Lock()
	p.idle = off
	p.mu.Unlock()
	p.retry()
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
