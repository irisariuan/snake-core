package engine

import (
	"context"
	"net/netip"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

// Sites that share an address (those one company carries, as a rule). The
// address alone does not say which of them a connection is for, and the one
// looked up last need not be it. Where a policy keeps another one's connections
// from going out directly more than that one's (guard), the connection is taken for the other's, unless it
// says itself that it is not (sniffs): the wrong way round, a site would leave
// its tunnel, past the kill switch, each time another one is looked up.

// namesFor are the names of addr in n for a flow that says none. shared: they
// are not those of the last lookup, as above.
func (e *Engine) namesFor(app config.App, n *names, addr netip.Addr) (_ []string, shared bool) {
	en := n.entry(addr)
	if len(en.others) == 0 {
		return e.ledNames(app, en, addr), false
	}
	e.awaitHome(context.Background()) // what the policies do depends on it
	last := e.ledNames(app, en, addr)
	plan := func(chain []string) route {
		return e.planOr(decide.Flow{App: app, Names: chain, Dst: addr}, false)
	}
	first := guardOf(plan(last))
	if first == refused || first == guarded {
		return last, false
	}
	if l, ok := e.plat.(interface{ OnLink(netip.Addr) bool }); ok && l.OnLink(addr) {
		return last, false // goes there as it is
	}
	best, names := first, last
	for _, o := range en.others {
		r := plan(o.names)
		if r.v.Redirect != "" && r.v.Redirect != o.ledTo {
			continue // the rule leads its connections elsewhere
		}
		if g := guardOf(r); g > best {
			names, best = o.names, g
		}
		if best == guarded {
			break
		}
	}
	return names, best != first
}

// guard is how much a policy keeps connections from going out directly.
type guard int

const (
	refused guard = iota - 1 // nothing goes out. No reason to refuse the other sites at the address
	unguarded
	tunnelled // while its tunnel works
	guarded   // always
)

// guardOf is what holds now for connections that go by r.
func guardOf(r route) guard {
	switch {
	case r.v.Action == config.ActionBlock || r.v.SendTo != "":
		return refused
	case r.via == "direct" || r.thenDirect && len(r.tuns) == 0:
		return unguarded
	case r.thenDirect:
		return tunnelled
	}
	return guarded
}
