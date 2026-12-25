package engine

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension/ask"
)

// Sites that share an address (those one company carries, as a rule). The
// address alone does not say which of them a connection is for, and the one
// looked up last need not be it. Where a policy keeps another one's connections
// from going out directly more than that one's (guard), the connection is taken for the other's, unless it
// says itself that it is not (sniffs): the wrong way round, a site would leave
// its tunnel, past the kill switch, each time another one is looked up.

// namesFor are the names in n of where a flow goes that says none. shared: it
// may be for another site than the one looked up last, as above, and what it
// says decides. The names are then those to go by when it does not.
func (e *Engine) namesFor(app config.App, n *names, network string, dst netip.AddrPort) (_ []string, shared bool) {
	addr := dst.Addr()
	en := n.entry(addr)
	if len(en.others) == 0 {
		return e.ledNames(app, en, addr), false
	}
	e.awaitHome(context.Background()) // what the policies do depends on it
	last := e.ledNames(app, en, addr)
	began := time.Now()
	plan := func(chain []string) route {
		f := decide.Flow{App: app, Names: chain, Dst: addr, Network: network, Port: dst.Port()}
		if time.Since(began) <= ask.Time { // else as if the extensions failed
			f.Extensions = e.answers(f, func(f decide.Flow) { e.planNow(f, false) })
		}
		e.mu.RLock()
		defer e.mu.RUnlock()
		return e.weighLocked(e.planLocked(f, false), f)
	}
	r := plan(last)
	first := guardOf(r)
	unsure := len(r.v.Perhaps) > 0
	// The name alone refuses it, so whether it is that site has to be read.
	shared = r.v.Rule == "leak:doh"
	if first == refused || first == guarded {
		return last, false // what the others may be is less
	}
	best, names := first, last
	for _, o := range en.others {
		r := plan(o.names)
		g := guardOf(r)
		// Where an extension failed, one may be kept more than another.
		maybe := len(r.v.Perhaps) > 0
		shared = shared || g > first || r.v.Rule == "leak:doh" || maybe || unsure
		if r.v.Redirect != "" && r.v.Redirect != o.ledTo {
			continue // the rule leads its connections elsewhere, not those of the others
		}
		if g > best {
			names, best = o.names, g
		}
		if best == guarded {
			break
		}
	}
	return names, shared
}

// guard is how much a policy keeps connections from going out directly.
type guard int

const (
	refused guard = iota - 1 // nothing goes out. No reason to refuse the other sites at the address
	unguarded
	perhaps   // directly, but an extension that failed may have wanted a tunnel, which is tried first
	tunnelled // while its tunnel works
	guarded   // always
)

// guardOf is what holds now for connections that go by r.
func guardOf(r route) guard {
	switch {
	case r.v.Rule == "leak:doh":
		return tunnelled // goes by the name: no reason to refuse the others
	case strings.HasPrefix(r.v.Rule, "leak:") && r.v.Rule != "leak:webrtc":
		return guarded // it would go another way, but never like this
	case r.v.Action == config.ActionBlock:
		return refused
	case r.open() && len(r.tuns) == 0 && len(r.perhaps) > 0:
		return perhaps
	case r.via == "direct" || r.thenDirect && len(r.tuns) == 0:
		return unguarded
	case r.thenDirect || r.hold && !r.v.KillSwitch: // or while it is on its way
		return tunnelled
	}
	return guarded
}
