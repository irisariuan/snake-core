package engine

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/rdns"
)

// Reverse DNS names (matchreversedns=1 of route: rules). A program that
// connects to an address nobody looked up here has no name to match. Its
// first connection is held for a moment while the address's own name is
// looked up, only when a rule could go by it.
//
// The question names the address, so it goes through the tunnel of the policy
// that has the rule, or nobody is asked: never directly, and not by way of a
// router, which would ask its own resolver. Without an answer the connection
// goes as it would without the option.

// ReverseNames returns the reverse DNS names of an address found before.
func (e *Engine) ReverseNames(a netip.Addr) []string { return e.reverse.Known(a) }

// withReverse is f with the reverse DNS names of its address, if they can
// matter.
func (e *Engine) withReverse(f decide.Flow) decide.Flow {
	if len(f.Names) > 0 || !rdns.Public(f.Dst) {
		return f
	}
	e.mu.RLock()
	none := !e.dec.UsesReverse() && time.Until(e.homeBy) <= 0
	e.mu.RUnlock()
	if none {
		return f
	}
	if l, ok := e.plat.(interface{ OnLink(netip.Addr) bool }); ok && l.OnLink(f.Dst) {
		return f
	}
	ctx, cancel := context.WithTimeout(context.Background(), rdns.Wait)
	defer cancel()
	e.awaitHome(ctx)
	if len(e.reverseWays(&f)) == 0 {
		// Nothing to ask for. What is known shows in the record, and an
		// exclusion counts (decide).
		f.Reverse = e.ReverseNames(f.Dst)
		return f
	}
	g := f
	f.Reverse = e.reverse.Names(ctx, f.Dst, e.refusesName(g), func(ctx context.Context) (rdns.Found, error) { return e.lookupReverse(ctx, g) })
	return f
}

// reverseWays are the policies that can ask for the names of f's address
// (decide.Engine.ReverseWays) as things are now, which f is told.
func (e *Engine) reverseWays(f *decide.Flow) []decide.Verdict {
	f.Extensions = e.answers(*f, func(f decide.Flow) { e.reverseWaysNow(&f) })
	return e.reverseWaysNow(f)
}

func (e *Engine) reverseWaysNow(f *decide.Flow) []decide.Verdict {
	e.mu.RLock()
	defer e.mu.RUnlock()
	paused := e.pause.Active(time.Now())
	if paused && !e.pause.KeepKill {
		return nil
	}
	f.At, f.Unplaced, f.Sessions, f.KillOnly = e.at, e.unplaced(), e.sessions, paused
	return e.dec.ReverseWays(*f)
}

// refusesName says which names are not to be looked up for f (blockdns=1).
func (e *Engine) refusesName(f decide.Flow) func(name string) bool {
	return func(name string) (no bool) {
		look := func(f decide.Flow) {
			e.mu.RLock()
			defer e.mu.RUnlock()
			f.At, f.Unplaced, f.Sessions = e.at, e.unplaced(), e.sessions
			_, no = e.dec.RefusesLookup(f)
		}
		f := decide.Flow{App: f.App, Names: []string{name}, Lookup: true, KillOnly: f.KillOnly}
		f.Extensions = e.looks(f, look)
		look(f)
		return no
	}
}

// lookupReverse asks for the names of f's address through the first of its
// policies' tunnels that gets an answer, in the order of the policies. After
// one with encrypted DNS that has a tunnel, the question does not go out in
// the open for another: whoever keeps the encrypted server from answering
// would get to read it.
func (e *Engine) lookupReverse(ctx context.Context, f decide.Flow) (rdns.Found, error) {
	skip := e.refusesName(f)
	for {
		e.mu.RLock()
		ch := e.setCh
		e.mu.RUnlock()
		still := e.unchanged()
		var failed error
		held, encrypted := false, false
		for _, v := range e.reverseWays(&f) {
			e.mu.RLock()
			r := e.routeLocked(v, netip.Addr{})
			e.mu.RUnlock()
			if v.Encrypted.Over != "" {
				encrypted = encrypted || len(r.tuns)+len(r.held) > 0
			} else if encrypted {
				continue
			}
			held = held || len(r.held) > 0
			for _, nt := range r.tuns {
				ask := e.askThrough(nt.t, v, still)
				if ask == nil {
					continue
				}
				found, err := rdns.Lookup(ctx, f.Dst, ask, skip)
				if err == nil {
					return found, nil
				}
				failed = err
			}
		}
		switch {
		case failed != nil:
			return rdns.Found{}, failed
		case !held:
			return rdns.Found{}, rdns.ErrNoWay
		}
		select { // a tunnel is on its way
		case <-ch:
		case <-ctx.Done():
			return rdns.Found{}, rdns.ErrNoWay
		}
	}
}

// askThrough sends DNS questions through a tunnel to the resolver that a
// policy's lookups go to (v is its verdict), encrypted if it says so. nil:
// the tunnel leads to no resolver that is known. still: see exchange.
func (e *Engine) askThrough(t Tunnel, v decide.Verdict, still func() bool) rdns.Ask {
	to, named := tunnelResolver(t, v, netip.AddrPort{})
	if !named {
		// The device's own, as for its lookups, but one in the network it
		// is in is not behind the tunnel.
		for _, a := range e.ownResolvers() {
			if a = a.Unmap(); !config.LocalNetwork(a) && t.Has(a) {
				to = netip.AddrPortFrom(a, 53)
				break
			}
		}
	}
	if !to.IsValid() || !t.Has(to.Addr()) {
		return nil
	}
	if v.Encrypted.Over != "" {
		return func(ctx context.Context, q []byte) []byte {
			resp, err := e.secure.client(t, v.Encrypted).Exchange(ctx, q)
			if err != nil {
				return nil
			}
			return resp
		}
	}
	return func(ctx context.Context, q []byte) []byte {
		return e.exchange(ctx, still, "udp", q, func(ctx context.Context) (net.Conn, error) {
			return t.DialContext(ctx, "udp", to.String())
		})
	}
}

// ownResolvers are the resolvers of the network the device is in.
func (e *Engine) ownResolvers() []netip.Addr {
	if e.real == nil {
		return nil
	}
	return e.real()
}
