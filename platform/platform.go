// Package platform is the operating system side of the core: the
// virtual interface the device's traffic is routed into, sockets that
// leave outside it, and the lookup of the program behind a connection.
package platform

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"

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
