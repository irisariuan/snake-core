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
	"slices"
	"strings"
	"syscall"

	"github.com/irisariuan/snake-core/shared/config"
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

// ChangeTeller is a NetworkWatcher that can say whether Changes tells of
// every change Refresh looks for. Then looking now and then is enough.
type ChangeTeller interface {
	// TellsChanges: false when the system could not be asked to tell, or
	// stopped telling.
	TellsChanges() bool
}

// Locals is a System whose capture may get other computers' packets
// without gateway mode, and that can tell this computer's addresses.
type Locals interface {
	Local(netip.Addr) bool
}

// Forwarder is a System that can take other devices' packets, sent to
// this computer as their gateway, into the capture (gateway mode), and
// send the capture's answers back to them.
type Forwarder interface {
	// Forward starts doing that for each ForwardIn: packets from its
	// Nets (the devices' IPv4 networks) that arrive on its interface
	// Lan. It stops it for every interface not named; none stops it.
	// Called again with the same arguments, it puts back what changed
	// behind its back. Close stops it too. It fails closed: without the
	// helper, the devices' packets are dropped, never forwarded past the
	// policies. Devices on one interface never reach another's
	// directly: on Linux such packets go into the capture (its policies
	// decide), on macOS and Windows they are dropped. Nor can they pose
	// as them: packets from another interface's networks are never
	// forwarded (on macOS they are dropped even when sent to this
	// computer).
	Forward(ins []ForwardIn) error
	// RealInterface is the real network's interface (the default
	// route's) now.
	RealInterface() (string, error)
	// RealRouter is the real network's router and its hardware address
	// ("" if unknown), to tell one network from another.
	RealRouter() (netip.Addr, string, error)
}

// ForwardIn is one interface whose devices' packets go into the
// capture (Forwarder): gateway mode's LAN, or the tunnel interface of
// a VPN server this computer runs.
type ForwardIn struct {
	Lan  string
	Nets []netip.Prefix
}

// normalForward checks and sorts ins for Forward: IPv4 networks only,
// masked, sorted and without repeats; interfaces sorted, each once, with
// a network, and never capture's own.
func normalForward(ins []ForwardIn, capture string, valid func(string) bool) ([]ForwardIn, error) {
	out := make([]ForwardIn, 0, len(ins))
	seen := map[string]bool{}
	for _, in := range ins {
		if in.Lan == capture || !valid(in.Lan) {
			return nil, fmt.Errorf("%q cannot be the devices' interface", in.Lan)
		}
		if seen[in.Lan] {
			return nil, fmt.Errorf("%s is named twice", in.Lan)
		}
		seen[in.Lan] = true
		var v4 []netip.Prefix
		for _, p := range in.Nets {
			if p.Addr().Is4() {
				v4 = append(v4, p.Masked())
			}
		}
		// Two addresses in one network give one network.
		slices.SortFunc(v4, netip.Prefix.Compare)
		v4 = slices.Compact(v4)
		if len(v4) == 0 {
			return nil, fmt.Errorf("%s has no IPv4 network", in.Lan)
		}
		out = append(out, ForwardIn{Lan: in.Lan, Nets: v4})
	}
	slices.SortFunc(out, func(a, b ForwardIn) int { return strings.Compare(a.Lan, b.Lan) })
	// One network behind two interfaces would make a device of one
	// look like the other's.
	for i, a := range out {
		for _, b := range out[i+1:] {
			for _, x := range a.Nets {
				for _, y := range b.Nets {
					if x.Overlaps(y) {
						return nil, fmt.Errorf("%s (%s) and %s (%s) overlap", a.Lan, x, b.Lan, y)
					}
				}
			}
		}
	}
	return out, nil
}

func sameForward(a, b []ForwardIn) bool {
	return slices.EqualFunc(a, b, func(x, y ForwardIn) bool { return x.Lan == y.Lan && slices.Equal(x.Nets, y.Nets) })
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
