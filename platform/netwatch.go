package platform

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Routing socket messages (route(4); xnu bsd/net/route.h). The values
// are the same on every BSD-derived system the helper runs on.
const (
	rtmVersion = 5
	rtmAdd     = 0x1
	rtmDelete  = 0x2
	rtmChange  = 0x3
	rtmNewAddr = 0xc
	rtmDelAddr = 0xd
	rtmIfInfo  = 0xe

	rtfHost      = 0x4
	rtfLLInfo    = 0x400
	rtfWasCloned = 0x20000
)

// routeMatters reads one routing socket message: true for a change of
// an interface, its addresses, or a route that is neither a host route
// nor a link-layer entry. Host routes are left out because the helper
// adds them itself (tunnel endpoints, resolvers) and the system adds one
// per neighbour it talks to (ARP, cloned routes); the default route and
// network routes are what moving to another network changes.
func routeMatters(m []byte) bool {
	// Every message starts: msglen u16, version u8, type u8.
	if len(m) < 4 || m[2] != rtmVersion {
		return false
	}
	switch m[3] {
	case rtmNewAddr, rtmDelAddr, rtmIfInfo:
		return true
	case rtmAdd, rtmDelete, rtmChange:
		// struct rt_msghdr: ..., index u16 at 4, int rtm_flags at 8,
		// in the machine's byte order (little-endian on arm64 and amd64).
		if len(m) < 12 {
			return false
		}
		flags := binary.LittleEndian.Uint32(m[8:12])
		return flags&(rtfHost|rtfLLInfo|rtfWasCloned) == 0
	}
	return false
}

// ifAddrs lists an interface's own addresses, link-local ones left out.
// (An IPv6 temporary address is replaced now and then; that counts as a
// new network, which only costs the tunnels a new session.)
func ifAddrs(ifi *net.Interface) string {
	as, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	var out []string
	for _, a := range as {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		out = append(out, p.String())
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// addrOn picks from addrs (as ifAddrs lists them) the IPv4 address on
// the router's network, else the first IPv4 one.
func addrOn(addrs string, gw netip.Addr) (netip.Addr, error) {
	var first netip.Addr
	for _, x := range strings.Split(addrs, ",") {
		p, err := netip.ParsePrefix(x)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		if p.Contains(gw) {
			return p.Addr(), nil
		}
		if !first.IsValid() {
			first = p.Addr()
		}
	}
	if !first.IsValid() {
		return first, errors.New("no IPv4 network yet")
	}
	return first, nil
}
