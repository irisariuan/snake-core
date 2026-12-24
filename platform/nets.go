package platform

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

// Neighbours is a System that can tell the private networks the device is
// connected to now from those elsewhere.
type Neighbours interface {
	// OnNetwork reports whether a is a private address the device reaches
	// without its default route: on a network one of its interfaces is on,
	// or one the system has a route of its own to.
	OnNetwork(a netip.Addr) bool
}

// netsLife is how long the networks read from the system are used: short
// enough to follow a move to another network, long enough that a program
// opening many connections does not make each one read them.
const netsLife = 2 * time.Second

// nets remembers the device's networks. The zero value is ready to use.
type nets struct {
	mu   sync.Mutex
	at   time.Time
	list []netip.Prefix
}

func (n *nets) contains(a netip.Addr, read func() []netip.Prefix) bool {
	return inNetworks(a, n.get(read))
}

func (n *nets) get(read func() []netip.Prefix) []netip.Prefix {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.at.IsZero() || time.Since(n.at) > netsLife {
		n.list, n.at = read(), time.Now()
	}
	return n.list
}

// inNetworks: only networks of private addresses count. A route to half of
// all addresses (another VPN's) is a default route by another name.
func inNetworks(a netip.Addr, list []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range list {
		if p.Contains(a) && config.LocalNetwork(p.Masked().Addr()) {
			return true
		}
	}
	return false
}

// interfaceNets are the networks of the addresses of the interfaces that
// are up.
func interfaceNets() []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}
