//go:build ios

package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// iPhone and iPad: the core runs inside the app's packet tunnel
// extension (Apple's NEPacketTunnelProvider).
//
//   - The system routes the device's traffic into the extension's
//     virtual interface and hands the packets over as data; there is no
//     file descriptor in Apple's API, so the interface here is a
//     ChanDevice fed by the extension.
//   - The core's own sockets are bound to the real interface (Wi-Fi or
//     cellular) with IP_BOUND_IF / IPV6_BOUND_IF. Apple: "if an app
//     creates a network connection that routes traffic over a specific
//     network interface, called scoping, then it supersedes the system
//     routing table"
//     (developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic).
//     The extension tells the core which interface that is (SetNetwork).
//   - The system resolver is set to DNS4/DNS6, addresses inside the
//     virtual interface, so every lookup comes to the core. A lookup
//     that leaves directly goes to the real network's resolvers, which
//     the extension reads before it changes the system's settings.
//   - iOS does not say which app owns a connection, so app rules never
//     match here.

// The resolver addresses the extension gives the system.
var (
	DNS4 = netip.MustParseAddr("198.18.0.2")
	DNS6 = netip.MustParseAddr("fd53:6e61:6b65::2")
)

// IOS is the iPhone's System.
type IOS struct {
	dev *ChanDevice

	mu        sync.Mutex
	ifName    string
	ifIndex   int
	gateway   netip.Addr
	resolvers []netip.Addr
	turn      int
}

// NewIOS makes the system. out receives the packets for the device's
// apps, one IP packet per call.
func NewIOS(out func(packet []byte)) *IOS {
	return &IOS{dev: NewChanDevice("snake", MTU, 1024, out)}
}

// Inject hands over a packet the system routed into the tunnel.
func (s *IOS) Inject(packet []byte) bool { return s.dev.Inject(packet) }

// SetNetwork tells the core about the real network: the interface its
// sockets must use (name and index, as NWPathMonitor reports them) and
// the network's resolvers. It reports whether the interface changed.
// Call it before the tunnel starts and at every change of the path.
func (s *IOS) SetNetwork(ifName string, ifIndex int, resolvers []string) bool {
	var rs []netip.Addr
	for _, r := range resolvers {
		// A link-local IPv6 resolver comes with its interface.
		a, err := netip.ParseAddr(strings.TrimSpace(r))
		if err != nil || a.Unmap() == DNS4 || a == DNS6 {
			continue
		}
		rs = append(rs, a.Unmap())
	}
	gw := findGateway(ifIndex)
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := ifName != s.ifName || ifIndex != s.ifIndex || gw != s.gateway
	s.ifName, s.ifIndex, s.gateway = ifName, ifIndex, gw
	// With the tunnel up the system may only report the tunnel's own
	// resolver; the ones known for this interface then stay.
	if len(rs) > 0 || changed {
		s.resolvers = rs
	}
	return changed
}

// Refresh implements the daemon's network watcher; the extension calls
// SetNetwork itself, so there is nothing to look at here.
func (s *IOS) Refresh() (bool, error) { return false, nil }

func (s *IOS) Device() tun.Device { return s.dev }
func (s *IOS) Name() string       { return "snake" }
func (s *IOS) Mark() uint32       { return 0 }

func (s *IOS) Gateway() netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gateway
}

// Protect needs nothing: the tunnels' sockets are bound to the real
// interface one by one (ProtectSocket).
func (s *IOS) Protect(netip.Addr) error { return nil }

// ProtectSocket binds a tunnel's own socket to the real interface.
func (s *IOS) ProtectSocket(fd int) error {
	s.mu.Lock()
	idx := s.ifIndex
	s.mu.Unlock()
	if idx == 0 {
		return errors.New("the real network interface is not known")
	}
	// The socket's family decides which of the two options applies; a
	// dual-stack IPv6 socket takes the IPv6 one.
	e6 := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
	e4 := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
	if e4 != nil && e6 != nil {
		return e4
	}
	return nil
}

func (s *IOS) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	s.mu.Lock()
	idx := s.ifIndex
	if dst.Port() == 53 && (dst.Addr() == DNS4 || dst.Addr() == DNS6) {
		if len(s.resolvers) == 0 {
			s.mu.Unlock()
			return nil, errors.New("this network's resolvers are not known")
		}
		// Each lookup goes to the next resolver, so one that does not
		// answer costs a retry, not every lookup.
		dst = netip.AddrPortFrom(s.resolvers[s.turn%len(s.resolvers)], 53)
		s.turn++
	}
	s.mu.Unlock()
	if idx == 0 {
		return nil, errors.New("the device is not connected to a network")
	}
	dl := net.Dialer{ControlContext: func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(nw, "6") {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
			}
			if serr == nil {
				serr = tag.Apply(ctx, nw, addr, fd)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return dl.DialContext(ctx, network, dst.String())
}

// App: iOS does not tell an extension which app a packet belongs to
// outside per-app VPN, which needs managed devices (Apple TN3134).
func (s *IOS) App(string, netip.AddrPort, netip.AddrPort) config.App { return config.App{} }

// Close has nothing to remove: the system takes the routes away with
// the tunnel.
func (s *IOS) Close() error { return nil }

// findGateway returns the IPv4 router of an interface, for connected
// mode (the home router is asked to prove itself there, so a wrong
// answer only means "not at home").
//
// iOS has no documented call for it. The routing table is read the BSD
// way; when the system refuses that, the first address of the
// interface's network is tried, which is where home routers sit.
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
