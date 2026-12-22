package engine

import (
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/decide"
)

// Pass and Learn, with TCP and UDP, make the Engine a flows.Handler: the
// source of connections where the system can also carry one itself
// (Apple's network extension on the Mac).

// Pass reports whether the connection from src to dst may be left to the
// system, because it would go out directly and unchanged. It then counts
// as decided and is recorded. It never waits: what cannot be said at once
// is false, and the connection comes through TCP or UDP as any other.
//
// UDP is never passed: one socket may talk to several addresses, and
// passing it for the first would let the others past their policies. Nor
// are lookups, which are answered here.
func (e *Engine) Pass(network string, src, dst netip.AddrPort) bool {
	if network != "tcp" || dst.Port() == 53 {
		return false
	}
	if real, ok := e.resolver(dst); !ok || real != dst {
		return false
	}
	app, ok := e.who(network, src, dst)
	if !ok {
		return false
	}
	e.mu.RLock()
	finding := time.Now().Before(e.homeBy)
	e.mu.RUnlock()
	if finding {
		return false
	}
	chain := e.namesOf(app, dst.Addr())
	r := e.plan(decide.Flow{App: app, Names: chain, Dst: dst.Addr(), Network: network, Port: dst.Port()})
	if r.via != "direct" || r.router != nil || r.direct != nil {
		return false
	}
	rec := Record{Time: time.Now(), Network: network, App: app, Dst: dst.String(), Verdict: r.v, Via: r.via}
	if len(chain) > 0 {
		rec.Name = chain[0]
	}
	e.record(rec)
	return true
}

// Learn remembers that a program connects to addr by name, where its
// lookup was not seen (answered from the system's cache). What a lookup
// said is kept: it also knows the names in between.
func (e *Engine) Learn(addr netip.Addr, name string) {
	name = cleanName(name)
	if name == "" {
		return
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return
	}
	for _, n := range e.names.get(addr) {
		if n == name {
			return
		}
	}
	e.names.add(addr, []string{name}, 0)
}
