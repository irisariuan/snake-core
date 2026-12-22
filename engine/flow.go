package engine

import (
	"net"
	"net/netip"

	"github.com/irisariuan/snake-core/config"
)

// Captures and Flow make the Engine a flows.Handler: connections whose
// program the system names (Apple's network extension on the Mac).

// Captures reports whether the virtual interface would get a connection
// to dst too: other ways (this network's devices, a virtual machine,
// another VPN's network) stay as they are. Lookups are left to the
// interface, which they are pointed at, as are the addresses only it has.
func (e *Engine) Captures(dst netip.AddrPort) bool {
	if dst.Port() == 53 {
		return false
	}
	if real, ok := e.resolver(dst); !ok || real != dst {
		return false
	}
	p, ok := e.plat.(interface{ Captures(netip.Addr) bool })
	return !ok || p.Captures(dst.Addr())
}

// Flow carries a connection of app to dst, as TCP does for one from the
// virtual interface. The name the program gave says which site it means,
// where several share an address.
func (e *Engine) Flow(app config.App, name string, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	e.extension.Add(1)
	chain := e.namesOf(app, dst.Addr())
	name = cleanName(name)
	if _, err := netip.ParseAddr(name); err == nil {
		name = ""
	}
	// A lookup of the same name is worth more: it has the names in between.
	if name != "" && (len(chain) == 0 || chain[0] != name) {
		chain = []string{name}
	}
	e.tcp(app, chain, dst, accept, reject)
}
