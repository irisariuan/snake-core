package engine

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
)

// Requests of an intercepted connection that a rewrite: line leads to another
// site. The policy that sends the connection through a tunnel takes them too, as
// if a redirect: rule of its own led there: its tunnel, its kill switch and its
// resolver. A connection that goes out directly, also because the tunnel does
// not work and there is no kill switch, says nothing about the other site: they
// go as the app's own connection there would. Either way the policies of now
// decide, and what they block stays blocked.

// elsewhere is the way of such requests (mitm.Way) on the connection f to dst.
type elsewhere struct {
	e     *Engine
	f     decide.Flow
	dst   netip.AddrPort
	names func() []string // those f goes by now
}

// viaTunnel: a policy has a tunnel or a router for it.
func viaTunnel(v decide.Verdict) bool {
	return v.Matched && (v.Action == config.ActionTunnel || v.Action == config.ActionRouter)
}

// led is the flow to name, by the policy that takes the connection. first is
// false if that goes out directly, and only if there is no other way.
func (w *elsewhere) led(name string) (f decide.Flow, first, only bool) {
	f = w.f
	f.Names, f.Lead, f.Opening = w.names(), netip.Addr{}, false
	v := w.e.planOr(f, false).v
	f.Into = name
	only = v.Action == config.ActionBlock || viaTunnel(v) && v.KillSwitch
	return f, only || viaTunnel(v), only
}

// Dial implements mitm.Way.
func (w *elsewhere) Dial(ctx context.Context, app config.App, name string, port uint16) (net.Conn, mitm.Led, error) {
	if f, first, only := w.led(name); first {
		c, _, err := w.e.dialVia(ctx, app, f.Names, false, name, netip.AddrPortFrom(w.dst.Addr(), port))
		if err == nil || only || ctx.Err() != nil {
			return c, mitm.Led{}, err
		}
	}
	return w.e.dialTo(ctx, app, name, port, func(a netip.Addr) error {
		if !w.e.leadsTo(app, a) {
			return errOwnAddress
		}
		return nil
	})
}

// Asker implements mitm.Way.
func (w *elsewhere) Asker(app config.App, name string) mitm.Ask {
	return func(ctx context.Context, network string, q []byte) []byte {
		if f, first, only := w.led(name); first {
			resp, _ := w.e.answerIn(ctx, time.Now(), app, w.e.resolverFor(f), network, q, &ledFlow{f, name}, 2)
			if resp != nil || only {
				return resp
			}
		}
		if ask := w.e.askFor(app, name); ask != nil {
			return ask(ctx, network, q)
		}
		return nil
	}
}

// blocksInto reports whether the policies block connections of f's app to
// f.Into, at an address of it if that is known. names are it and what it is an
// alias of (nil: not looked up yet).
func (e *Engine) blocksInto(f decide.Flow, names []string, addr netip.Addr) (decide.Verdict, bool) {
	if f.Into == "" {
		return decide.Verdict{}, false
	}
	if len(names) == 0 {
		names = e.namedBy(f.App, f.Into)
	}
	if a, err := netip.ParseAddr(f.Into); err == nil {
		names, addr = nil, a
	}
	v := e.planOr(decide.Flow{App: f.App, Names: names, Dst: addr, Network: f.Network, Port: f.Port}, false).v
	return v, v.Action == config.ActionBlock
}
