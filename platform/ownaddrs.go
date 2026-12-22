//go:build darwin || windows

package platform

import (
	"net"
	"net/netip"
)

// ownAddrs are this computer's IPv4 addresses the devices behind lan
// must not send as, sorted: all of lan's, and those of its other
// interfaces, up or not, that are on the devices' networks (Ethernet
// and Wi-Fi on one network, an unplugged card with a fixed address).
// The engine takes packets from any of them for this computer's own.
// at is one of lan's own on the devices' networks (zero: none).
func ownAddrs(lan string, nets []netip.Prefix) (own []netip.Addr, at netip.Addr, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, at, err
	}
	all := map[string][]netip.Prefix{}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			if ifc.Name == lan {
				return nil, at, err
			}
			continue // gone in between
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				all[ifc.Name] = append(all[ifc.Name], p)
			}
		}
	}
	own, at = ownOf(all, lan, nets)
	return own, at, nil
}
