//go:build darwin

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/procinfo"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// macOS, without Apple's Network Extension (which needs a paid developer
// account): a root process opens a utun interface and adds routes, with
// the commands wg-quick's darwin.bash uses.
//
//   - 0.0.0.0/1 and 128.0.0.0/1 (and ::/1, 8000::/1) point at the utun:
//     together they cover everything and win over the default route
//     without replacing it.
//   - The core's own sockets are bound to the real interface with
//     IP_BOUND_IF / IPV6_BOUND_IF (xnu bsd/netinet/in.h, in6.h).
//   - A tunnel endpoint gets a host route through the real gateway.
//   - The system's resolvers get host routes into the utun: they are
//     usually on the local network, which the two half routes do not
//     cover, and the core must see the lookups to know names.
type darwin struct {
	dev  tun.Device
	name string

	mu       sync.Mutex
	realIf   string
	realIdx  int
	gw4, gw6 string
	added    [][]string // route delete arguments, to undo
}

// Open creates the utun and routes the device's traffic into it. It
// needs root.
func Open(name string) (System, error) {
	if name == "" {
		name = "utun"
	}
	d := &darwin{}
	if err := d.findReal(); err != nil {
		return nil, err
	}
	dev, err := tun.CreateTUN(name, MTU)
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	d.dev = dev
	if d.name, err = dev.Name(); err != nil {
		dev.Close()
		return nil, err
	}
	a4, a6 := Addr4.Addr().String(), Addr6.Addr().String()
	steps := [][]string{
		{"ifconfig", d.name, "inet", a4 + "/32", a4, "alias"},
		{"ifconfig", d.name, "inet6", a6 + "/128", "alias"},
		{"ifconfig", d.name, "up"},
	}
	for i, s := range steps {
		if _, err := run(s[0], s[1:]...); err != nil && i != 1 {
			dev.Close()
			return nil, err
		}
	}
	for _, r := range [][]string{
		{"-inet", "0.0.0.0/1"}, {"-inet", "128.0.0.0/1"},
		{"-inet6", "::/1"}, {"-inet6", "8000::/1"},
	} {
		if err := d.route(r[0], r[1], "-interface", d.name); err != nil && r[0] == "-inet" {
			d.Close()
			dev.Close()
			return nil, err
		}
	}
	// Sockets bound to the real interface look routes up in that
	// interface's scope. The default route of the primary interface is
	// not scoped, and the half routes above belong to the utun, so
	// without a scoped default route such a socket finds no route for
	// anything beyond the local network ("network is unreachable", seen
	// on macOS 26).
	d.mu.Lock()
	realIf, gw4, gw6 := d.realIf, d.gw4, d.gw6
	d.mu.Unlock()
	if gw4 != "" {
		d.scoped("-inet", gw4, realIf)
	}
	if gw6 != "" {
		d.scoped("-inet6", gw6, realIf)
	}
	for _, r := range resolvers() {
		fam := "-inet"
		if r.Is6() {
			fam = "-inet6"
		}
		d.route(fam, r.String(), "-interface", d.name)
	}
	return d, nil
}

// route adds a route and remembers how to remove it.
func (d *darwin) route(family, dst string, how ...string) error {
	args := append([]string{"-q", "-n", "add", family, dst}, how...)
	if _, err := run("route", args...); err != nil {
		return err
	}
	d.mu.Lock()
	d.added = append(d.added, []string{"-q", "-n", "delete", family, dst})
	d.mu.Unlock()
	return nil
}

// scoped adds a default route in the real interface's scope, unless the
// system already has one there.
func (d *darwin) scoped(family, gateway, ifname string) {
	// An IPv6 link-local gateway is printed with its interface.
	gateway, _, _ = strings.Cut(gateway, "%")
	args := []string{"-q", "-n", "add", family, "default", gateway, "-ifscope", ifname}
	if _, err := run("route", args...); err != nil {
		return
	}
	d.mu.Lock()
	d.added = append(d.added, []string{"-q", "-n", "delete", family, "default", "-ifscope", ifname})
	d.mu.Unlock()
}

// findReal reads the default routes: the interface and gateway traffic
// leaves through.
func (d *darwin) findReal() error {
	out4, err := run("netstat", "-nr", "-f", "inet")
	if err != nil {
		return err
	}
	out6, _ := run("netstat", "-nr", "-f", "inet6")
	gw4, if4 := defaultRoute(out4)
	gw6, if6 := defaultRoute(out6)
	name := if4
	if name == "" {
		name = if6
	}
	if name == "" {
		return errors.New("no default route: the Mac is not connected to a network")
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.realIf, d.realIdx, d.gw4, d.gw6 = name, ifi.Index, gw4, gw6
	d.mu.Unlock()
	return nil
}

// resolvers reads the name servers of /etc/resolv.conf.
func resolvers() []netip.Addr {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return parseResolvConf(string(b))
}

func (d *darwin) Device() tun.Device { return d.dev }
func (d *darwin) Name() string       { return d.name }
func (d *darwin) Mark() uint32       { return 0 }

func (d *darwin) Gateway() netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, _ := netip.ParseAddr(d.gw4)
	return a
}

func (d *darwin) Protect(endpoint netip.Addr) error {
	d.mu.Lock()
	gw4, gw6 := d.gw4, d.gw6
	d.mu.Unlock()
	if endpoint.Unmap().Is4() {
		if gw4 == "" {
			return errors.New("no IPv4 gateway for the tunnel endpoint")
		}
		return d.route("-inet", endpoint.Unmap().String(), "-gateway", gw4)
	}
	if gw6 == "" {
		return errors.New("no IPv6 gateway for the tunnel endpoint")
	}
	return d.route("-inet6", endpoint.String(), "-gateway", gw6)
}

func (d *darwin) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	d.mu.Lock()
	idx := d.realIdx
	d.mu.Unlock()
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

func (d *darwin) App(network string, src, dst netip.AddrPort) config.App {
	a, _ := procinfo.Find(network, src, dst)
	return a
}

func (d *darwin) Close() error {
	d.mu.Lock()
	added := d.added
	d.added = nil
	d.mu.Unlock()
	for i := len(added) - 1; i >= 0; i-- {
		run("route", added[i]...)
	}
	return nil
}
