package engine

import (
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

// Sites by server name (config.Config.SniffSNI): a program that asks an
// encrypted DNS server of its own connects to addresses with no name
// known here. Its connection says the name itself, in its first bytes,
// unless it hides it (ECH): then this is the name of the company that
// carries the site.
//
// It is only what the program says. An address that was looked up here
// keeps the name of its lookup.

// noIPv6Life is how long connections to IPv6 addresses are not answered
// early once one could not be opened directly. Programs try IPv6 and IPv4
// side by side and keep the one that is answered first: on a network
// without IPv6 that must not be the one that leads nowhere.
const noIPv6Life = time.Minute

// sniffs reports whether a connection is to be read before it is decided.
func (e *Engine) sniffs(app config.App, network string, chain []string, dst netip.AddrPort) bool {
	if len(chain) > 0 || dst.Port() != 443 {
		return false
	}
	e.mu.RLock()
	on := e.dec.SniffSNI() && !e.pause.Active(time.Now())
	e.mu.RUnlock()
	if !on {
		return false
	}
	if l, ok := e.plat.(interface{ OnLink(netip.Addr) bool }); ok && l.OnLink(dst.Addr()) {
		return false
	}
	if network == "udp" || dst.Addr().Unmap().Is4() {
		return true
	}
	// What would be refused, or cannot be opened, is so at once.
	r := e.planOr(decide.Flow{App: app, Dst: dst.Addr(), Network: network, Port: dst.Port()}, false)
	if r.via == "block" || r.v.Action == config.ActionTunnel && len(r.tuns) == 0 && !r.thenDirect {
		return false
	}
	directly := r.via == "direct" || r.v.Action == config.ActionTunnel && len(r.tuns) == 0
	return !directly || time.Now().UnixNano() > e.noIPv6.Load()
}

// namedBy is the names of a connection that says it is for name: with what
// the name is known to be an alias of, as for a lookup.
func (e *Engine) namedBy(app config.App, name string) []string {
	if a := e.aliasOf(app, name); len(a.chain) > 0 {
		return a.chain
	}
	return []string{name}
}
