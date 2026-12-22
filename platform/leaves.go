package platform

import (
	"net"
	"net/netip"
)

// leaves reports whether the system's routes send connections to a out
// from one of the addresses in from. Connecting a UDP socket sends
// nothing: it only makes the system look up the route and choose the
// source address.
func leaves(a netip.Addr, from ...netip.Addr) bool {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return false
	}
	defer c.Close()
	l, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return false
	}
	src := l.AddrPort().Addr().Unmap()
	for _, f := range from {
		if src == f {
			return true
		}
	}
	return false
}
