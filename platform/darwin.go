//go:build darwin && !ios

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/irisariuan/snake-core/procinfo"
	"github.com/irisariuan/snake-core/shared/config"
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
//   - A resolver on the local network (most often the router itself)
//     also gets a route of its own in the real interface's scope, so
//     the core's bound sockets still find it on the link (linkRoute).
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
	// resolverSet: the system was given the helper's resolver address.
	resolverSet bool
	// Routes that follow the real network, kept apart from added so a
	// network change can move them (see Refresh).
	scopes    []string            // families with a scoped default route of ours
	endpoints map[netip.Addr]bool // protected tunnel endpoints
	dns       map[netip.Addr]bool // resolvers routed into the utun
	nets      nets
	links     map[netip.Addr]string // resolvers on the local network: the interface of their link route

	tellsRoutes atomic.Bool // the routing socket is read (watchRoutes)
	dnsWatch    *dnsWatch   // nil until Open is done

	fwMu sync.Mutex
	fw   *forwarding  // gateway mode (forward_darwin.go), nil when off
	real []netip.Addr // the real network's resolvers, as last read
}

// Open creates the utun and routes the device's traffic into it. It
// needs root.
func Open(name string) (System, error) {
	if name == "" {
		name = "utun"
	}
	// Gateway mode's changes that a helper that died left behind.
	cleanupForwarding()
	d := &darwin{endpoints: map[netip.Addr]bool{}, dns: map[netip.Addr]bool{}, links: map[netip.Addr]string{}, changes: make(chan struct{}, 1), rtsock: -1}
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
	// Last: lookups go to the helper's resolver address from here on.
	// If it cannot be set, lookups stay as the system had them.
	d.resolverSet = setSystemResolver() == nil
	d.watchRoutes()
	d.dnsWatch = watchDNS(d.signal)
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
	d.tellsRoutes.Store(true)
	go func() {
		defer d.tellsRoutes.Store(false)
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

// TellsChanges: the routing socket and the watch of the resolvers both run.
func (d *darwin) TellsChanges() bool { return d.tellsRoutes.Load() && d.dnsWatch.tells() }

// Changes signals soon after the routes, addresses or resolvers changed.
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
	d.real = resolvers()
	for _, r := range d.real {
		want[r] = true
		// First, so the link-layer entry is never without a way back.
		d.linkRoute(r)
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
	for r := range d.links {
		if !want[r] {
			d.dropLink(r)
		}
	}
}

// onLink reports whether a is on the real interface's own network: it
// is reached on the link, not through the gateway. d.mu is held.
func (d *darwin) onLink(a netip.Addr) bool {
	a = a.Unmap()
	for _, s := range strings.Split(d.addrs, ",") {
		if p, err := netip.ParsePrefix(s); err == nil && p.Masked().Contains(a) && p.Addr() != a {
			return true
		}
	}
	return false
}

// OnLink reports whether a is on the network the Mac is connected to.
func (d *darwin) OnLink(a netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.onLink(a)
}

// OnNetwork implements Neighbours. The networks' own routes win over the
// utun's, so this is for what comes here all the same: a resolver, and the
// packets of devices this computer serves.
func (d *darwin) OnNetwork(a netip.Addr) bool { return d.nets.contains(a, interfaceNets) }

// Captures reports whether the system's routes lead connections to a into
// the utun.
func (d *darwin) Captures(a netip.Addr) bool { return leaves(a, Addr4.Addr(), Addr6.Addr()) }

// linkRoute keeps a resolver on the local network reachable for the
// core's own sockets. Its route into the utun hides the network's own
// route from lookups in the real interface's scope (xnu bsd/net/route.c
// rt_lookup_common: an unscoped best match on another interface is
// dropped, and only routes of the scope are searched). The resolver's
// link-layer (ARP) entry, a route of that scope, is still found while
// it lives; once it is gone (expired, or the link went down and came
// back) nothing can make a new one, and the lookup ends at the scoped
// default route. When the resolver is the router, that route's gateway
// is the address being looked up: every bound connection then fails at
// once, to the router and through it (measured on macOS 26.7: curl
// --interface fails in 2 ms until the entry can come back). A cloning
// route for the address in the interface's scope, like the ones the
// system keeps for interfaces that are not the primary one, gives such
// lookups a route that makes link-layer entries again. d.mu is held.
func (d *darwin) linkRoute(r netip.Addr) {
	if !d.onLink(r) || d.realIf == "" {
		return
	}
	if at, ok := d.links[r]; ok {
		if at == d.realIf {
			return
		}
		d.dropLink(r)
	}
	exists, err := routeCmd("-n", "add", family(r), "-net", netip.PrefixFrom(r, r.BitLen()).String(), "-interface", d.realIf, "-ifscope", d.realIf, "-cloning")
	if err == nil || exists {
		d.links[r] = d.realIf
	}
}

// dropLink removes a resolver's link route. d.mu is held.
func (d *darwin) dropLink(r netip.Addr) {
	routeCmd("-n", "delete", family(r), "-net", netip.PrefixFrom(r, r.BitLen()).String(), "-ifscope", d.links[r])
	delete(d.links, r)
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
		// The link routes belong to the network that was left.
		for r := range d.links {
			d.dropLink(r)
		}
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

// resolvers lists the real network's name servers: those the system
// asks for any name (`scutil --dns`), without the helper's own entry.
// /etc/resolv.conf, the file read before, names the helper's resolver
// address while its entry is set.
func resolvers() []netip.Addr {
	if out, err := run("scutil", "--dns"); err == nil {
		if r := parseScutilDNS(out, DNS4, DNS6); len(r) > 0 {
			return r
		}
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var real []netip.Addr
	for _, a := range parseResolvConf(string(b)) {
		if a != DNS4 && a != DNS6 {
			real = append(real, a)
		}
	}
	return real
}

// The system resolver (mDNSResponder, which answers the lookups of
// Safari, curl and most programs) sends its queries from sockets bound
// to the real interface when its resolver belongs to that interface:
// they leave on the network itself, whatever the routes say, and the
// core never sees them (measured on macOS 26.7 with tcpdump: with the
// network's resolver routed into the utun, every query still left on
// en0). Without the names the core cannot match site rules for those
// programs, nor list their lookups.
//
// So the system is given a resolver of its own inside the capture: an
// entry in the dynamic store with the address DNS4 for all names (an
// empty SupplementalMatchDomains entry, as VPN scripts set it). The
// system lists it first and without an interface, its queries follow
// the routes into the utun (measured the same way), and the engine
// answers them through the real network's resolvers (Resolvers). The
// entry is not a saved setting: it lives in configd's memory and is
// removed by Close, by Cleanup at the next start, and by a restart of
// the Mac. The network's own resolver stays in the system's list for
// programs that ask through one interface.
const resolverKey = "State:/Network/Service/com.ariuan.snake.helper/DNS"

func setSystemResolver() error {
	return scutil("d.init\nd.add ServerAddresses * " + DNS4.String() + "\nd.add SupplementalMatchDomains * \"\"\nset " + resolverKey + "\n")
}

// Cleanup removes what a helper that did not stop cleanly left in the
// system: its resolver entry, which without the helper's interface
// would send every lookup nowhere, and gateway mode's forwarding and pf
// rules, which know this Mac's addresses of that time only. Call it
// when the helper starts and when it is removed.
func Cleanup() {
	cleanupForwarding()
	scutil("remove " + resolverKey + "\n")
}

func scutil(commands string) error {
	cmd := exec.Command("scutil")
	cmd.Stdin = strings.NewReader(commands)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scutil: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Resolvers lists the real network's resolvers, for the lookups sent to
// the helper's resolver address (ResolverSource).
func (d *darwin) Resolvers() []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]netip.Addr(nil), d.real...)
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
	// An endpoint on the local network (a server at home, or the router
	// itself) is reached on the link: the half routes do not cover it,
	// and a route through the gateway would send its packets the long
	// way round (or, for the gateway itself, be refused: xnu rt_setgate
	// "a host route with the destination equal to the gateway").
	if d.onLink(ep) {
		// Its route through the gateway of the network before a change
		// goes (not a resolver's route into the utun, which has the
		// same destination).
		if d.endpoints[ep] && !d.dns[ep] {
			routeCmd("-n", "delete", family(ep), "-host", ep.String())
		}
		return nil
	}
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

// ListenControl binds a server socket to the real network's interface
// (IP_BOUND_IF, IPV6_BOUND_IF), as DialDirect does: what it sends then
// leaves there instead of following the virtual interface's routes.
// TCP connections accepted on it inherit the binding (xnu tcp_input.c).
// A bound socket still receives on every interface (the binding limits
// receiving only on interfaces marked for restricted receive).
func (d *darwin) ListenControl(network, _ string, c syscall.RawConn) error {
	d.mu.Lock()
	idx := d.realIdx
	d.mu.Unlock()
	if idx == 0 {
		// No network yet: an unbound server's replies would follow the
		// helper's routes into its own capture. Refuse; the server
		// starts on the next network change.
		return errors.New("no network yet")
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		if strings.HasSuffix(network, "6") {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
		}
	}); err != nil {
		return err
	}
	return serr
}

// ListenFollowsNetwork: the binding names the interface of the moment.
func (d *darwin) ListenFollowsNetwork() bool { return true }

func (d *darwin) App(network string, src, dst netip.AddrPort) config.App {
	a, _ := procinfo.Find(network, src, dst)
	return a
}

func (d *darwin) Close() error {
	d.fwMu.Lock()
	d.unforwardLocked()
	d.fwMu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	// First: lookups go back to the network's resolver before the
	// routes into the utun are gone.
	if d.resolverSet {
		Cleanup()
		d.resolverSet = false
	}
	d.dnsWatch.close()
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
	for r := range d.links {
		d.dropLink(r)
	}
	d.dropScopes()
	for i := len(d.added) - 1; i >= 0; i-- {
		routeCmd(d.added[i]...)
	}
	d.added = nil
	return nil
}
