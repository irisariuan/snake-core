//go:build darwin && !ios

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
	addrs    string // the real interface's own addresses: a new network can have the same gateway
	offline  bool   // no default route at the last look
	changes  chan struct{}
	rtsock   int        // routing socket (route(4)) whose messages signal changes; -1 when none
	added    [][]string // route delete arguments, to undo
	// Routes that follow the real network, kept apart from added so a
	// network change can move them (see Refresh).
	scopes    []string            // families with a scoped default route of ours
	endpoints map[netip.Addr]bool // protected tunnel endpoints
	dns       map[netip.Addr]bool // resolvers routed into the utun
}

// Open creates the utun and routes the device's traffic into it. It
// needs root.
func Open(name string) (System, error) {
	if name == "" {
		name = "utun"
	}
	d := &darwin{endpoints: map[netip.Addr]bool{}, dns: map[netip.Addr]bool{}, changes: make(chan struct{}, 1), rtsock: -1}
	// With no network (a Mac starting up before Wi-Fi joined, or with
	// none in reach) the interface and its routes are made all the
	// same: Refresh fills in the network when one comes. Failing here
	// would only have the service manager start the helper again and
	// again.
	realIf, idx, gw4, gw6, addrs, err := findReal()
	switch {
	case errors.Is(err, ErrNoNetwork):
		d.offline = true
	case err != nil:
		return nil, err
	}
	d.realIf, d.realIdx, d.gw4, d.gw6, d.addrs = realIf, idx, gw4, gw6, addrs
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
	d.mu.Lock()
	d.addScopes()
	d.syncResolvers()
	d.mu.Unlock()
	d.watchRoutes()
	return d, nil
}

// watchRoutes reads the routing socket (route(4); message layout in xnu
// bsd/net/route.h) and signals Changes when a route that is not a host
// or link-layer entry, or an interface or its addresses, changed. Host
// routes are left out: the helper adds them itself (endpoints,
// resolvers), and the system adds one per neighbour (ARP).
func (d *darwin) watchRoutes() {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return // the interval check still runs
	}
	d.rtsock = fd
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if err == unix.EINTR || err == unix.ENOBUFS {
					// ENOBUFS: messages were lost; something changed.
					d.signal()
					continue
				}
				return // closed by Close
			}
			if routeMatters(buf[:n]) {
				d.signal()
			}
		}
	}()
}

func (d *darwin) signal() {
	select {
	case d.changes <- struct{}{}:
	default:
	}
}

// Changes signals soon after the routes or addresses changed.
func (d *darwin) Changes() <-chan struct{} { return d.changes }

// Offline: there was no default route at the last look.
func (d *darwin) Offline() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.offline
}

// routeCmd runs route and reads its output, since route exits 0 even
// when the change was refused (see routeFailed).
func routeCmd(args ...string) (exists bool, err error) {
	out, err := run("route", args...)
	if err != nil {
		return false, err
	}
	if failed, exists := routeFailed(out); failed {
		return exists, fmt.Errorf("route %s: %s", strings.Join(args, " "), strings.TrimSpace(out))
	}
	return false, nil
}

// route adds a route and remembers how to remove it.
func (d *darwin) route(family, dst string, how ...string) error {
	args := append([]string{"-n", "add", family, dst}, how...)
	if _, err := routeCmd(args...); err != nil {
		return err
	}
	d.mu.Lock()
	d.added = append(d.added, []string{"-n", "delete", family, dst})
	d.mu.Unlock()
	return nil
}

// addScopes adds default routes in the real interface's scope, where
// the system has none. Sockets bound to the real interface look routes
// up in that interface's scope. The default route of the primary
// interface is not scoped, and the half routes belong to the utun, so
// without a scoped default route such a socket finds no route for
// anything beyond the local network ("network is unreachable", seen on
// macOS 26). d.mu is held.
func (d *darwin) addScopes() {
	for _, s := range [][2]string{{"-inet", d.gw4}, {"-inet6", d.gw6}} {
		if s[1] == "" {
			continue
		}
		// An IPv6 link-local gateway is printed with its interface.
		gw, _, _ := strings.Cut(s[1], "%")
		// "File exists": the system has its own there; leave it alone.
		if _, err := routeCmd("-n", "add", s[0], "default", gw, "-ifscope", d.realIf); err == nil {
			d.scopes = append(d.scopes, s[0])
		}
	}
}

// dropScopes removes the scoped default routes addScopes added. d.mu
// is held.
func (d *darwin) dropScopes() {
	for _, fam := range d.scopes {
		routeCmd("-n", "delete", fam, "default", "-ifscope", d.realIf)
	}
	d.scopes = nil
}

// syncResolvers routes the system's current resolvers into the utun and
// removes the routes of resolvers it no longer uses. d.mu is held.
func (d *darwin) syncResolvers() {
	want := map[netip.Addr]bool{}
	for _, r := range resolvers() {
		want[r] = true
		if d.dns[r] {
			continue
		}
		if _, err := routeCmd("-n", "add", family(r), r.String(), "-interface", d.name); err == nil {
			d.dns[r] = true
		}
	}
	for r := range d.dns {
		if !want[r] {
			routeCmd("-n", "delete", family(r), r.String())
			delete(d.dns, r)
		}
	}
}

func family(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "-inet"
	}
	return "-inet6"
}

// findReal reads the default routes: the interface and gateways traffic
// leaves through.
func findReal() (iface string, index int, gw4, gw6, addrs string, err error) {
	out4, err := run("netstat", "-nr", "-f", "inet")
	if err != nil {
		return "", 0, "", "", "", err
	}
	out6, _ := run("netstat", "-nr", "-f", "inet6")
	gw4, if4 := defaultRoute(out4)
	gw6, if6 := defaultRoute(out6)
	iface = if4
	if iface == "" {
		iface = if6
	}
	if iface == "" {
		return "", 0, "", "", "", ErrNoNetwork
	}
	// Each family's gateway only counts on the chosen interface.
	if if4 != iface {
		gw4 = ""
	}
	if if6 != iface {
		gw6 = ""
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return "", 0, "", "", "", err
	}
	return iface, ifi.Index, gw4, gw6, ifAddrs(ifi), nil
}

// Refresh looks at the real network again. When the Mac moved to
// another network (another Wi-Fi, Wi-Fi to Ethernet, a new router), it
// moves the routes that follow the real network: the scoped default
// routes, the tunnel endpoints' host routes and the resolvers' routes;
// DialDirect binds to the new interface from then on. It reports
// whether anything changed. With no network at all it keeps the old
// state and returns an error.
func (d *darwin) Refresh() (bool, error) {
	iface, idx, gw4, gw6, addrs, err := findReal()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		if errors.Is(err, ErrNoNetwork) {
			d.offline = true
		}
		return false, err
	}
	d.offline = false
	// Another Wi-Fi often has its router at the same address
	// (192.168.1.1); the Mac's own address on it tells the networks apart.
	changed := iface != d.realIf || idx != d.realIdx || gw4 != d.gw4 || gw6 != d.gw6 || addrs != d.addrs
	if changed {
		d.dropScopes()
		d.realIf, d.realIdx, d.gw4, d.gw6, d.addrs = iface, idx, gw4, gw6, addrs
		d.addScopes()
		var errs []error
		for ep := range d.endpoints {
			if err := d.protectLocked(ep); err != nil {
				errs = append(errs, err)
			}
		}
		err = errors.Join(errs...)
	}
	// Resolvers can change without the gateway changing (a new DHCP
	// lease), so they are checked every time.
	d.syncResolvers()
	return changed, err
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

// Protect gives a tunnel endpoint a host route through the real
// gateway. The route is remembered, moved by Refresh when the network
// changes, and removed by Close.
func (d *darwin) Protect(endpoint netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.protectLocked(endpoint.Unmap()); err != nil {
		return err
	}
	d.endpoints[endpoint.Unmap()] = true
	return nil
}

// protectLocked adds or moves an endpoint's host route. d.mu is held.
func (d *darwin) protectLocked(ep netip.Addr) error {
	gw := d.gw4
	if !ep.Is4() {
		// A link-local gateway keeps its %interface: route needs it.
		gw = d.gw6
	}
	if gw == "" {
		if ep.Is4() {
			return errors.New("no IPv4 gateway for the tunnel endpoint")
		}
		return errors.New("no IPv6 gateway for the tunnel endpoint")
	}
	args := []string{"-n", "add", family(ep), "-host", ep.String(), gw}
	exists, err := routeCmd(args...)
	if exists {
		// Ours from before (an earlier configuration, or the network
		// before a change): point it at the current gateway.
		args[1] = "change"
		_, err = routeCmd(args...)
	}
	return err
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
	defer d.mu.Unlock()
	if d.rtsock >= 0 {
		unix.Close(d.rtsock)
		d.rtsock = -1
	}
	for ep := range d.endpoints {
		routeCmd("-n", "delete", family(ep), "-host", ep.String())
	}
	d.endpoints = map[netip.Addr]bool{}
	for r := range d.dns {
		routeCmd("-n", "delete", family(r), r.String())
	}
	d.dns = map[netip.Addr]bool{}
	d.dropScopes()
	for i := len(d.added) - 1; i >= 0; i-- {
		routeCmd(d.added[i]...)
	}
	d.added = nil
	return nil
}
