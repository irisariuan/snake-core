// Package platform is the operating system side of the core: the
// virtual interface the device's traffic is routed into, sockets that
// leave outside it, and the lookup of the program behind a connection.
package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"golang.zx2c4.com/wireguard/tun"
)

// Addresses of the virtual interface: from 198.18.0.0/15, which RFC 2544
// reserves for benchmarking and is not routed on the internet, and a
// unique local IPv6 prefix.
var (
	Addr4 = netip.MustParsePrefix("198.18.0.1/30")
	Addr6 = netip.MustParsePrefix("fd53:6e61:6b65::1/126")
)

// Addresses apps are given as their resolver where the app, not the
// helper, sets up the interface (phones): inside the interface's own
// network, so lookups always arrive in the capture. The engine answers
// them through the real network's resolvers (ResolverSource).
var (
	DNS4 = netip.MustParseAddr("198.18.0.2")
	DNS6 = netip.MustParseAddr("fd53:6e61:6b65::2")
)

// SocketProtector is a System that keeps single sockets out of the
// capture (Android: VpnService.protect; iPhone: binding to the physical
// interface). The daemon calls it for every socket a tunnel opens.
type SocketProtector interface {
	ProtectSocket(fd int) error
}

// ResolverSource is a System that knows the resolvers of the real
// network and gives apps DNS4 and DNS6 as theirs.
type ResolverSource interface {
	Resolvers() []netip.Addr
}

// ErrNoNetwork: the device is connected to no network (no default
// route). Open still succeeds then; Refresh reports it until a network
// comes.
var ErrNoNetwork = errors.New("no default route: the device is not connected to a network")

// NetworkWatcher is a System that follows the real network (macOS,
// Windows).
type NetworkWatcher interface {
	// Refresh looks at the real network again and moves the routes
	// that follow it. It reports whether the network changed, and
	// ErrNoNetwork while there is none (the old state is kept, so a
	// return to the same network is no change).
	Refresh() (changed bool, err error)
	// Offline: there was no network at the last look.
	Offline() bool
	// Changes delivers a signal soon after the system's routes or
	// addresses changed, so a change is looked at without waiting for
	// the next interval. Signals may come for changes that matter not.
	Changes() <-chan struct{}
}

// Forwarder is a System that can take other devices' packets, sent to
// this computer as their gateway, into the capture (gateway mode), and
// send the capture's answers back to them.
type Forwarder interface {
	// Forward starts doing that for packets from nets (the devices'
	// IPv4 networks) that arrive on the interface named lan, and stops
	// it for any interface before; "" stops it. Called again with the
	// same arguments, it puts back what changed behind its back. Close
	// stops it too. It fails closed: without the helper, the devices'
	// packets are dropped, never forwarded past the policies.
	Forward(lan string, nets []netip.Prefix) error
	// RealInterface is the real network's interface (the default
	// route's) now.
	RealInterface() (string, error)
	// RealRouter is the real network's router and its hardware address
	// ("" if unknown), to tell one network from another.
	RealRouter() (netip.Addr, string, error)
}

// ListenControl is a System that keeps the sockets of a server this
// device runs (package server) outside the capture, so answers to its
// clients leave through the real network: a mark (Linux) or a bound
// interface (macOS, Windows). It is a net.ListenConfig Control
// function. On macOS and Windows the binding names the real interface
// of the moment: after a network change the server must listen again.
type ListenControl interface {
	ListenControl(network, address string, c syscall.RawConn) error
	// ListenFollowsNetwork: the binding names the interface of the
	// moment, so a network change needs new sockets.
	ListenFollowsNetwork() bool
}

// MTU of the virtual interface.
const MTU = 1500

// System is an opened platform.
type System interface {
	// Device is the virtual interface. The capture owns and closes it.
	Device() tun.Device
	// Name is the interface's name.
	Name() string
	// DialDirect opens a connection through the real network.
	DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error)
	// App finds the program that owns a connection.
	App(network string, src, dst netip.AddrPort) config.App
	// Gateway is the IPv4 router of the real network, the zero address
	// when there is none.
	Gateway() netip.Addr
	// Mark is the packet mark that keeps a tunnel's own packets out of
	// the capture (0 where the platform uses Protect instead).
	Mark() uint32
	// Protect keeps traffic to a tunnel endpoint out of the capture.
	Protect(endpoint netip.Addr) error
	// Close removes the routes. It does not close the device.
	Close() error
}

// run executes a command and returns its output with the error.
func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
