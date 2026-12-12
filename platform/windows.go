//go:build windows

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/procinfo"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Windows: the virtual interface is a Wintun adapter (wintun.dll next
// to the program; creating one needs an administrator or the system
// account). The same idea as on the Mac:
//
//   - 0.0.0.0/1 and 128.0.0.0/1 (and ::/1, 8000::/1) point at the
//     adapter: together they cover everything and win over the default
//     route without replacing it. They disappear with the adapter.
//   - The core's own sockets are bound to the real interface with
//     IP_UNICAST_IF / IPV6_UNICAST_IF ("Gets or sets the outgoing
//     interface for sending IPv4 traffic", Microsoft's IPPROTO_IP
//     socket options; WireGuard for Windows does the same).
//   - A tunnel endpoint gets a host route through the real gateway.
//   - Name lookups: the adapter gets a resolver address of its own
//     (DNS4, inside the adapter's subnet) and the lowest interface
//     metric, so Windows asks there first. Lookups sent to it arrive in
//     the capture and are passed on to the real network's resolvers
//     (RealResolver).
type win struct {
	dev  tun.Device
	name string
	luid winipcfg.LUID

	mu        sync.Mutex
	real      realNet
	endpoints map[netip.Addr]winipcfg.LUID // protected endpoint -> interface its route is on
}

// DNS4 is the resolver address Windows is given for the adapter.
var DNS4 = netip.MustParseAddr("198.18.0.2")

// adapterGUID keeps the adapter the same one across starts, so Windows
// does not count a new network every time.
var adapterGUID = windows.GUID{Data1: 0x536e616b, Data2: 0x6500, Data3: 0x4c69, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x01}}

// realNet is the network traffic really leaves through.
type realNet struct {
	luid     winipcfg.LUID
	index    uint32
	gw4, gw6 netip.Addr
	dns      []netip.Addr
}

func (r realNet) same(o realNet) bool {
	return r.luid == o.luid && r.index == o.index && r.gw4 == o.gw4 && r.gw6 == o.gw6
}

// Open creates the adapter and routes the device's traffic into it.
func Open(name string) (System, error) {
	if name == "" {
		name = "Snake"
	}
	real, err := findReal(0)
	if err != nil {
		return nil, err
	}
	tun.WintunTunnelType = "Snake"
	dev, err := tun.CreateTUNWithRequestedGUID(name, &adapterGUID, MTU)
	if err != nil {
		return nil, fmt.Errorf("create the Wintun adapter: %w", err)
	}
	w := &win{dev: dev, name: name, real: real, endpoints: map[netip.Addr]winipcfg.LUID{}}
	w.luid = winipcfg.LUID(dev.(*tun.NativeTun).LUID())
	if err := w.configure(); err != nil {
		dev.Close()
		return nil, err
	}
	return w, nil
}

func (w *win) configure() error {
	if err := w.luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{Addr4}); err != nil {
		return fmt.Errorf("set the adapter's address: %w", err)
	}
	// IPv6 can be switched off on the machine.
	v6 := w.luid.SetIPAddressesForFamily(windows.AF_INET6, []netip.Prefix{Addr6}) == nil
	for _, fam := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		ipif, err := w.luid.IPInterface(fam)
		if err != nil {
			if fam == windows.AF_INET {
				return err
			}
			v6 = false
			continue
		}
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.ManagedAddressConfigurationSupported = false
		ipif.OtherStatefulConfigurationSupported = false
		ipif.NLMTU = MTU
		ipif.UseAutomaticMetric = false
		ipif.Metric = 0
		if err := ipif.Set(); err != nil && fam == windows.AF_INET {
			return fmt.Errorf("set the adapter's metric: %w", err)
		}
	}
	zero4, zero6 := netip.IPv4Unspecified(), netip.IPv6Unspecified()
	for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := w.luid.AddRoute(netip.MustParsePrefix(r), zero4, 0); err != nil {
			return fmt.Errorf("route %s: %w", r, err)
		}
	}
	if v6 {
		for _, r := range []string{"::/1", "8000::/1"} {
			w.luid.AddRoute(netip.MustParsePrefix(r), zero6, 0)
		}
	}
	if err := w.luid.SetDNS(windows.AF_INET, []netip.Addr{DNS4}, nil); err != nil {
		return fmt.Errorf("set the adapter's resolver: %w", err)
	}
	return nil
}

// findReal reads the default routes: the interface and gateways traffic
// leaves through, and that interface's resolvers. self is left out.
func findReal(self winipcfg.LUID) (realNet, error) {
	type best struct {
		luid   winipcfg.LUID
		index  uint32
		gw     netip.Addr
		metric uint32
		ok     bool
	}
	pick := func(fam winipcfg.AddressFamily) best {
		var b best
		rows, err := winipcfg.GetIPForwardTable2(fam)
		if err != nil {
			return b
		}
		for i := range rows {
			r := &rows[i]
			if r.DestinationPrefix.PrefixLength != 0 || r.InterfaceLUID == self || (self == 0 && isOurs(r.InterfaceLUID)) {
				continue
			}
			ifrow, err := r.InterfaceLUID.Interface()
			if err != nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
				continue
			}
			metric := r.Metric
			if ipif, err := r.InterfaceLUID.IPInterface(fam); err == nil {
				metric += ipif.Metric
			}
			if !b.ok || metric < b.metric {
				b = best{r.InterfaceLUID, r.InterfaceIndex, r.NextHop.Addr(), metric, true}
			}
		}
		return b
	}
	b4, b6 := pick(windows.AF_INET), pick(windows.AF_INET6)
	var n realNet
	switch {
	case b4.ok:
		n.luid, n.index, n.gw4 = b4.luid, b4.index, b4.gw
		if b6.ok && b6.luid == b4.luid {
			n.gw6 = b6.gw
		}
	case b6.ok:
		n.luid, n.index, n.gw6 = b6.luid, b6.index, b6.gw
	default:
		return n, errors.New("no default route: the computer is not connected to a network")
	}
	n.dns = resolversOf(n.luid)
	return n, nil
}

// isOurs: an adapter left over from a helper that was killed.
func isOurs(luid winipcfg.LUID) bool {
	guid, err := luid.GUID()
	return err == nil && *guid == adapterGUID
}

// resolversOf lists the name servers Windows has for an interface.
func resolversOf(luid winipcfg.LUID) []netip.Addr {
	addrs, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a.LUID != luid {
			continue
		}
		for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
			ip, ok := netip.AddrFromSlice(d.Address.IP())
			if !ok {
				continue
			}
			ip = ip.Unmap()
			// Site-local fec0:0:0:ffff::1-3 are placeholders Windows
			// lists when an interface has no IPv6 resolver.
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || strings.HasPrefix(ip.String(), "fec0:") {
				continue
			}
			out = append(out, ip)
		}
	}
	return out
}

func (w *win) Device() tun.Device { return w.dev }
func (w *win) Name() string       { return w.name }
func (w *win) Mark() uint32       { return 0 }

func (w *win) Gateway() netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.real.gw4
}

// RealResolver maps the adapter's own resolver address to a resolver
// of the real network; any other server stays as it is.
func (w *win) RealResolver(server netip.AddrPort) netip.AddrPort {
	if server.Addr().Unmap() != DNS4 {
		return server
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	// IPv4 first: every network that has a resolver has one over IPv4.
	for _, want4 := range []bool{true, false} {
		for _, r := range w.real.dns {
			if r.Is4() == want4 {
				return netip.AddrPortFrom(r, server.Port())
			}
		}
	}
	return server
}

// Refresh looks at the real network again and, when the computer moved
// to another one, moves the tunnel endpoints' host routes; DialDirect
// binds to the new interface from then on. It reports whether anything
// changed. With no network at all it keeps the old state and returns
// an error.
func (w *win) Refresh() (bool, error) {
	real, err := findReal(w.luid)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		return false, err
	}
	changed := !real.same(w.real)
	w.real = real
	if !changed {
		return false, nil
	}
	var errs []error
	for ep := range w.endpoints {
		if err := w.protectLocked(ep); err != nil {
			errs = append(errs, err)
		}
	}
	return true, errors.Join(errs...)
}

// Protect gives a tunnel endpoint a host route through the real
// gateway. The route is remembered, moved by Refresh when the network
// changes, and removed by Close.
func (w *win) Protect(endpoint netip.Addr) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.protectLocked(endpoint.Unmap())
}

func (w *win) protectLocked(ep netip.Addr) error {
	gw, bits := w.real.gw4, 32
	if !ep.Is4() {
		gw, bits = w.real.gw6, 128
	}
	if !gw.IsValid() {
		if ep.Is4() {
			return errors.New("no IPv4 gateway for the tunnel endpoint")
		}
		return errors.New("no IPv6 gateway for the tunnel endpoint")
	}
	dst := netip.PrefixFrom(ep, bits)
	if old, ok := w.endpoints[ep]; ok {
		// The gateway it went through is not known any more: remove
		// whatever route to it is on the old interface.
		deleteRoutes(old, dst)
		delete(w.endpoints, ep)
	}
	err := w.real.luid.AddRoute(dst, gw, 0)
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("route to the tunnel endpoint %s: %w", ep, err)
	}
	w.endpoints[ep] = w.real.luid
	return nil
}

// deleteRoutes removes every route to dst on an interface.
func deleteRoutes(luid winipcfg.LUID, dst netip.Prefix) {
	fam := winipcfg.AddressFamily(windows.AF_INET)
	if !dst.Addr().Is4() {
		fam = windows.AF_INET6
	}
	rows, err := winipcfg.GetIPForwardTable2(fam)
	if err != nil {
		return
	}
	for i := range rows {
		if rows[i].InterfaceLUID == luid && rows[i].DestinationPrefix.Prefix() == dst {
			rows[i].Delete()
		}
	}
}

func (w *win) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if dst.Addr() == DNS4 {
		// A lookup over TCP, sent to the adapter's resolver address.
		if dst = w.RealResolver(dst); dst.Addr() == DNS4 {
			return nil, errors.New("the network has no resolver")
		}
	}
	w.mu.Lock()
	real := w.real
	w.mu.Unlock()
	v6 := !dst.Addr().Is4()
	if v6 && !real.gw6.IsValid() && !dst.Addr().IsLinkLocalUnicast() && !dst.Addr().IsPrivate() {
		return nil, errors.New("the network has no IPv6")
	}
	dl := net.Dialer{}
	var sock *tag.Socket
	if m, marked := tag.From(ctx); marked {
		sock = &tag.Socket{}
		if m.Register != nil {
			// The router must know the port before the first packet.
			local, port, err := freePort(network, v6)
			if err != nil {
				return nil, err
			}
			dl.LocalAddr, sock.Port = local, port
		}
		ctx = tag.WithSocket(ctx, sock)
	}
	dl.ControlContext = func(ctx context.Context, nw, addr string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			// A destination on this computer is reached without an
			// interface.
			if !dst.Addr().IsLoopback() {
				serr = bindToInterface(windows.Handle(fd), v6, real.index)
			}
			if serr == nil {
				serr = tag.Apply(ctx, nw, addr, fd)
			}
		}); err != nil {
			return err
		}
		return serr
	}
	nw := network + "4"
	if v6 {
		nw = network + "6"
	}
	c, err := dl.DialContext(ctx, nw, dst.String())
	if err != nil {
		sock.Release()
		return nil, err
	}
	if sock == nil {
		return c, nil
	}
	return &taggedConn{Conn: c, sock: sock}, nil
}

// taggedConn leaves its QoS flow when it closes.
type taggedConn struct {
	net.Conn
	sock *tag.Socket
	once sync.Once
}

func (t *taggedConn) Close() error {
	t.once.Do(t.sock.Release)
	return t.Conn.Close()
}

// CloseWrite passes a half-close on (the engine's relay uses it).
func (t *taggedConn) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return t.Conn.Close()
}

// freePort asks Windows for an unused local port.
func freePort(network string, v6 bool) (net.Addr, int, error) {
	host := "0.0.0.0:0"
	if v6 {
		host = "[::]:0"
	}
	if strings.HasPrefix(network, "udp") {
		c, err := net.ListenPacket("udp", host)
		if err != nil {
			return nil, 0, err
		}
		a := c.LocalAddr().(*net.UDPAddr)
		c.Close()
		return &net.UDPAddr{Port: a.Port}, a.Port, nil
	}
	l, err := net.Listen("tcp", host)
	if err != nil {
		return nil, 0, err
	}
	a := l.Addr().(*net.TCPAddr)
	l.Close()
	return &net.TCPAddr{Port: a.Port}, a.Port, nil
}

const (
	ipUnicastIF   = 31 // IP_UNICAST_IF
	ipv6UnicastIF = 31 // IPV6_UNICAST_IF
)

// bindToInterface makes a socket send through one interface. For IPv4
// the index is passed in network byte order, for IPv6 in host byte
// order (Microsoft's socket option tables say so for each).
func bindToInterface(h windows.Handle, v6 bool, index uint32) error {
	if v6 {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIF, int(index))
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], index)
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIF, int(*(*uint32)(unsafe.Pointer(&b[0]))))
}

func (w *win) App(network string, src, dst netip.AddrPort) config.App {
	a, _ := procinfo.Find(network, src, dst)
	return a
}

// Close removes the endpoint routes. The adapter's own routes and
// resolver go away with the adapter, which the capture closes.
func (w *win) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ep, luid := range w.endpoints {
		bits := 32
		if !ep.Is4() {
			bits = 128
		}
		deleteRoutes(luid, netip.PrefixFrom(ep, bits))
	}
	w.endpoints = map[netip.Addr]winipcfg.LUID{}
	return nil
}
