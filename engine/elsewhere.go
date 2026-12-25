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
// resolver. A connection that goes out directly says nothing about the other
// site: they go as the app's own connection there would. Either way the policies
// of now decide, and what they block stays blocked.

// elsewhere is the way of such requests (mitm.Way) on the connection f to dst.
type elsewhere struct {
	e     *Engine
	f     decide.Flow
	dst   netip.AddrPort
	names func() []string // those f goes by now
}

// led is the flow to name, by the policy that takes the connection. ok is false
// if the connection goes out directly.
func (w *elsewhere) led(name string) (f decide.Flow, ok bool) {
	f = w.f
	f.Names, f.Into, f.Lead, f.Opening = w.names(), name, netip.Addr{}, false
	v := w.e.planOr(f, false).v
	return f, v.Matched && v.Action != config.ActionDirect
}

// Dial implements mitm.Way.
func (w *elsewhere) Dial(ctx context.Context, app config.App, name string, port uint16) (net.Conn, mitm.Led, error) {
	if f, ok := w.led(name); ok {
		c, _, err := w.e.dialVia(ctx, app, f.Names, false, name, netip.AddrPortFrom(w.dst.Addr(), port))
		return c, mitm.Led{}, err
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
		if f, ok := w.led(name); ok {
			resp, _ := w.e.answerIn(ctx, time.Now(), app, w.e.resolverFor(f), network, q, &ledFlow{f, name}, 2)
			return resp
		}
		if ask := w.e.askFor(app, name); ask != nil {
			return ask(ctx, network, q)
		}
		return nil
	}
}

// blocksInto reports whether the policies block connections of f's app to
// f.Into, at an address of it if that is known.
func (e *Engine) blocksInto(f decide.Flow, addr netip.Addr) (decide.Verdict, bool) {
	if f.Into == "" {
		return decide.Verdict{}, false
	}
	names := e.namedBy(f.App, f.Into) // also what it is an alias of, if that is known
	if a, err := netip.ParseAddr(f.Into); err == nil {
		names, addr = nil, a
	}
	v := e.planOr(decide.Flow{App: f.App, Names: names, Dst: addr, Network: f.Network, Port: f.Port}, false).v
	return v, v.Action == config.ActionBlock
}
