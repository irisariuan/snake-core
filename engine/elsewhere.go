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
	e   *Engine
	f   decide.Flow
	dst netip.AddrPort
	// said is the name that the connection says itself, if that is known and
	// not hidden.
	said string
}

// viaTunnel: a policy has a tunnel or a router for it.
func viaTunnel(v decide.Verdict) bool {
	return v.Matched && (v.Action == config.ActionTunnel || v.Action == config.ActionRouter)
}

// flow is the connection by its names of now, and own how it would go: as
// Engine.plan says, but it is not opened. Like that of a connection, the answer
// waits until it is known whether this network is home.
func (w *elsewhere) flow(ctx context.Context) (f decide.Flow, own route) {
	e := w.e
	f = w.f
	if f.Lead, f.Opening = (netip.Addr{}), false; w.said != "" && len(f.Names) == 0 {
		f.Names = e.namedBy(f.App, w.said)
	}
	e.awaitHome(ctx)
	f.Extensions = e.looks(f, func(f decide.Flow) { e.planNow(f, false) })
	e.mu.RLock()
	defer e.mu.RUnlock()
	own = e.weighLocked(e.planLocked(f, false), f)
	f.Extensions = nil
	return f, own
}

// led is the flow to name, by the policy that takes the connection. first is
// false if that goes out directly and nothing says otherwise.
func (w *elsewhere) led(ctx context.Context, name string) (f decide.Flow, own route, first bool) {
	f, own = w.flow(ctx)
	f.Into = name
	v := own.v.Likely(false)
	return f, own, v.Action == config.ActionBlock || viaTunnel(v)
}

// free reports whether a connection that goes by r may go out directly when no
// tunnel carries it: one that is on its way, or a kill switch, says no. So does
// an extension that failed: not every way that it may have wanted was tried.
func free(r route) bool { return r.open() && len(r.v.Perhaps) == 0 }

// lets reports whether requests may go another way after the tunnel failed them:
// if the connection may go out directly, as it was before that and as it is now.
func (w *elsewhere) lets(ctx context.Context, was route) bool {
	if !free(was) {
		return false
	}
	_, now := w.flow(ctx)
	return ctx.Err() == nil && free(now)
}

// Dial implements mitm.Way.
func (w *elsewhere) Dial(ctx context.Context, app config.App, name string, port uint16) (net.Conn, mitm.Led, error) {
	if f, own, first := w.led(ctx, name); first {
		tctx, cancel := ctx, context.CancelFunc(func() {})
		if until, ok := ctx.Deadline(); ok && free(own) { // some of the time is for the other way
			tctx, cancel = context.WithTimeout(ctx, time.Until(until)/2)
		}
		c, _, err := w.e.dialVia(tctx, app, f.Names, false, name, netip.AddrPortFrom(w.dst.Addr(), port))
		cancel()
		if err == nil || !w.lets(ctx, own) {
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
		if f, own, first := w.led(ctx, name); first {
			resp, _ := w.e.answerIn(asOwn(ctx), time.Now(), app, w.e.resolverFor(f), network, q, &ledFlow{f, name}, 2)
			if resp != nil || !w.lets(ctx, own) {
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
	v := e.planOr(e.intoOf(f, names, addr), false).v
	return v, v.Action == config.ActionBlock
}

// intoOf is f as its app's own connection to f.Into (see blocksInto).
func (e *Engine) intoOf(f decide.Flow, names []string, addr netip.Addr) decide.Flow {
	if len(names) == 0 {
		names = e.namedBy(f.App, f.Into)
	}
	if a, err := netip.ParseAddr(f.Into); err == nil {
		names, addr = nil, a
	}
	return decide.Flow{App: f.App, Names: names, Dst: addr, Network: f.Network, Port: f.Port}
}
