//go:build darwin

package platform

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// AppleHost is the Host of the iPhone and iPad app, where the core
// runs inside the app's packet tunnel extension (Apple's
// NEPacketTunnelProvider). Use it with NewHosted and a ChanDevice:
// Apple's API passes packets as data, there is no file descriptor.
//
//   - Every socket of the core is bound to the real interface (Wi-Fi
//     or cellular) with IP_BOUND_IF / IPV6_BOUND_IF. Apple: "if an app
//     creates a network connection that routes traffic over a specific
//     network interface, called scoping, then it supersedes the system
//     routing table"
//     (developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic).
//     The extension says which interface that is (SetNetwork).
//   - The real network's resolvers are read by the extension before it
//     points the system's resolver at the core.
//   - iOS does not say which app owns a connection outside per-app
//     VPN, which needs managed devices (Apple TN3134), so app rules
//     never match.
type AppleHost struct {
	mu        sync.Mutex
	ifName    string
	ifIndex   int
	gateway   netip.Addr
	resolvers []netip.Addr
	nets      nets
}

// SetNetwork tells the core about the real network: the interface its
// sockets must use (name and index, as NWPathMonitor reports them) and
// the network's resolvers. It reports whether the interface or its
// router changed. Call it before routing starts and at every change of
// the network path.
func (h *AppleHost) SetNetwork(ifName string, ifIndex int, resolvers []netip.Addr) bool {
	var rs []netip.Addr
	for _, a := range resolvers {
		if a = a.Unmap(); a != DNS4 && a != DNS6 {
			rs = append(rs, a)
		}
	}
	gw := findGateway(ifIndex)
	h.mu.Lock()
	defer h.mu.Unlock()
	changed := ifName != h.ifName || ifIndex != h.ifIndex || gw != h.gateway
	h.ifName, h.ifIndex, h.gateway = ifName, ifIndex, gw
	// While the tunnel is up the system may only name the tunnel's own
	// resolver; what is known for this interface then stays.
	if len(rs) > 0 || changed {
		h.resolvers = rs
	}
	return changed
}

// Protect binds a socket that is not connected yet to the real
// interface.
func (h *AppleHost) Protect(fd int) error {
	h.mu.Lock()
	idx := h.ifIndex
	h.mu.Unlock()
	if idx == 0 {
		return errors.New("the device is not connected to a network")
	}
	// The socket's family decides which option applies; a socket for
	// both families takes both.
	e6 := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
	e4 := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
	if e4 != nil && e6 != nil {
		return e4
	}
	return nil
}

func (h *AppleHost) App(string, netip.AddrPort, netip.AddrPort) config.App { return config.App{} }

// Networks implements NetworkHost.
func (h *AppleHost) Networks() ([]netip.Prefix, bool) { return h.nets.get(interfaceNets), true }

func (h *AppleHost) Gateway() netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gateway
}

func (h *AppleHost) Resolvers() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]netip.Addr(nil), h.resolvers...)
}

// findGateway returns the IPv4 router of an interface, for connected
// mode. The home router has to prove itself with its key there, so a
// wrong answer only means "not at home".
//
// iOS has no documented call for it. The routing table is read the BSD
// way; when the system refuses that, the first address of the
// interface's network is tried, which is where home routers usually
// sit.
func findGateway(ifIndex int) netip.Addr {
	if ifIndex == 0 {
		return netip.Addr{}
	}
	if rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0); err == nil {
		if msgs, err := route.ParseRIB(route.RIBTypeRoute, rib); err == nil {
			for _, m := range msgs {
				rm, ok := m.(*route.RouteMessage)
				if !ok || rm.Index != ifIndex || rm.Flags&unix.RTF_GATEWAY == 0 || len(rm.Addrs) <= unix.RTAX_GATEWAY {
					continue
				}
				dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
				if !ok || dst.IP != [4]byte{} {
					continue
				}
				if gw, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok {
					return netip.AddrFrom4(gw.IP)
				}
			}
		}
	}
	ifi, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return netip.Addr{}
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() || p.Bits() > 30 || !p.Addr().IsPrivate() {
			continue
		}
		return p.Masked().Addr().Next()
	}
	return netip.Addr{}
}
