//go:build windows

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/procinfo"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/tag"
	"github.com/tailscale/wf"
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
	nets nets
	dev  tun.Device
	name string
	luid winipcfg.LUID

	mu        sync.Mutex
	real      realNet
	offline   bool                         // no default route at the last look
	endpoints map[netip.Addr]winipcfg.LUID // protected endpoint -> interface its route is on

	changes chan struct{}
	unwatch []func() error // the change callbacks' Unregister

	fwMu sync.Mutex
	// fwClosed: Close ran, interfaceBack does nothing more; fwBack
	// counts the interfaceBack calls running.
	fwClosed bool
	fwBack   sync.WaitGroup
	fw       *forwarding // gateway mode's changes (forward_windows.go)
	wfp      *wf.Session // open while gateway mode runs
	// Reading the devices' packets (devread_windows.go).
	give    func([]byte)
	readers map[uint64]*devReader // by the interface's LUID
	fwRules []inbound.Rule        // in the firewall for them
	// fwRulesAt: when they were last seen there.
	fwRulesAt time.Time
}

// adapterGUID keeps the adapter the same one across starts, so Windows
// does not count a new network every time.
var adapterGUID = windows.GUID{Data1: 0x536e616b, Data2: 0x6500, Data3: 0x4c69, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x01}}

// realNet is the network traffic really leaves through.
type realNet struct {
	luid     winipcfg.LUID
	index    uint32
	gw4, gw6 netip.Addr
	dns      []netip.Addr
	// addrs are the interface's own addresses: another Wi-Fi often has
	// its router at the same address, and the computer's own address
	// there tells the networks apart.
	addrs string
}

func (r realNet) same(o realNet) bool {
	return r.luid == o.luid && r.index == o.index && r.gw4 == o.gw4 && r.gw6 == o.gw6 && r.addrs == o.addrs
}

// Open creates the adapter and routes the device's traffic into it.
func Open(name string) (System, error) {
	if name == "" {
		name = "Snake"
	}
	// With no network the adapter is made all the same; Refresh fills
	// the network in when one comes. Failing here would only have the
	// service manager start the helper again and again.
	real, err := findReal(0)
	offline := errors.Is(err, ErrNoNetwork)
	if err != nil && !offline {
		return nil, err
	}
	tun.WintunTunnelType = "Snake"
	dev, err := tun.CreateTUNWithRequestedGUID(name, &adapterGUID, MTU)
	if err != nil {
		return nil, fmt.Errorf("create the Wintun adapter: %w", err)
	}
	w := &win{dev: dev, name: name, real: real, offline: offline, endpoints: map[netip.Addr]winipcfg.LUID{}, changes: make(chan struct{}, 1)}
	w.luid = winipcfg.LUID(dev.(*tun.NativeTun).LUID())
	// Gateway mode's changes that a helper that died left behind; the
	// adapter first, in case its forwarding setting outlived it. What
	// cannot be undone now stays recorded (cleanupForwarding).
	fwState.Lock()
	err = cleanupForwarding(nil, false)
	fwState.Unlock()
	if err != nil {
		log.Printf("gateway: left over from before, not undone yet: %v", err)
	}
	if err := w.configure(); err != nil {
		dev.Close()
		return nil, err
	}
	w.watch()
	return w, nil
}

// watch asks Windows to call back when a default route or an address of
// another interface changes (NotifyRouteChange2 and
// NotifyUnicastIpAddressChange, through winipcfg), to signal Changes.
// Without the callbacks the interval check still runs.
func (w *win) watch() {
	if cb, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibIPforwardRow2) {
		if r != nil && r.DestinationPrefix.PrefixLength == 0 && r.InterfaceLUID != w.luid {
			w.signal()
		}
	}); err == nil {
		w.unwatch = append(w.unwatch, cb.Unregister)
	}
	// An interface that comes (back): forwarding it had before gateway
	// mode, when it was missing at cleanup, is put back now (see
	// restoreGoneLocked), whether gateway mode runs or not, while
	// routing is on; otherwise at the next start.
	if cb, err := winipcfg.RegisterInterfaceChangeCallback(func(t winipcfg.MibNotificationType, ifc *winipcfg.MibIPInterfaceRow) {
		if t == winipcfg.MibAddInstance && ifc != nil && ifc.Family == windows.AF_INET && ifc.InterfaceLUID != w.luid {
			w.fwMu.Lock()
			closed := w.fwClosed
			if !closed {
				w.fwBack.Add(1)
			}
			w.fwMu.Unlock()
			if !closed {
				go func() { defer w.fwBack.Done(); w.interfaceBack() }()
			}
		}
	}); err == nil {
		w.unwatch = append(w.unwatch, cb.Unregister)
	}
	if cb, err := winipcfg.RegisterUnicastAddressChangeCallback(func(_ winipcfg.MibNotificationType, a *winipcfg.MibUnicastIPAddressRow) {
		if a != nil && a.InterfaceLUID != w.luid {
			w.signal()
		}
	}); err == nil {
		w.unwatch = append(w.unwatch, cb.Unregister)
	}
}

func (w *win) signal() {
	select {
	case w.changes <- struct{}{}:
	default:
	}
}

// Changes signals soon after a default route or an address changed.
func (w *win) Changes() <-chan struct{} { return w.changes }

// Offline: there was no default route at the last look.
func (w *win) Offline() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.offline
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
		return n, ErrNoNetwork
	}
	n.dns = resolversOf(n.luid)
	if ifi, err := net.InterfaceByIndex(int(n.index)); err == nil {
		n.addrs = ifAddrs(ifi)
	}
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
		if errors.Is(err, ErrNoNetwork) {
			w.offline = true
		}
		return false, err
	}
	w.offline = false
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
	nw := network + "4"
	if v6 {
		nw = network + "6"
	}
	return tag.Dial(ctx, nw, dst, func(fd uintptr) error {
		// A destination on this computer is reached without an
		// interface.
		if dst.Addr().IsLoopback() {
			return nil
		}
		return bindToInterface(windows.Handle(fd), v6, real.index)
	})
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

// ListenControl makes a server socket send through the real network's
// interface (IP_UNICAST_IF, IPV6_UNICAST_IF), as DialDirect does; it
// still receives on every interface. A dual-stack socket gets both.
func (w *win) ListenControl(network, _ string, c syscall.RawConn) error {
	w.mu.Lock()
	idx := w.real.index
	w.mu.Unlock()
	if idx == 0 {
		// No network yet: an unbound server's replies would follow the
		// helper's routes into its own capture. Refuse; the server
		// starts on the next network change.
		return errors.New("no network yet")
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if strings.HasSuffix(network, "6") {
			if serr = bindToInterface(h, true, idx); serr != nil {
				return
			}
			// IPv4 on a dual-stack socket goes by the IPv4 option;
			// an IPv6-only socket refuses it, which is fine.
			_ = bindToInterface(h, false, idx)
			return
		}
		serr = bindToInterface(h, false, idx)
	}); err != nil {
		return err
	}
	return serr
}

// ListenFollowsNetwork: the binding names the interface of the moment.
func (w *win) ListenFollowsNetwork() bool { return true }

// OnNetwork implements Neighbours. The networks' own routes win over the
// adapter's, so this is for the packets of devices this computer serves.
func (w *win) OnNetwork(a netip.Addr) bool { return w.nets.contains(a, interfaceNets) }

func (w *win) App(network string, src, dst netip.AddrPort) config.App {
	a, _ := procinfo.Find(network, src, dst)
	return a
}

// Close undoes gateway mode and removes the endpoint routes. The
// adapter's own routes and resolver go away with the adapter, which the
// capture closes.
func (w *win) Close() error {
	w.fwMu.Lock()
	w.fwClosed = true
	fwState.Lock()
	w.unforwardLocked()
	fwState.Unlock()
	w.fwMu.Unlock()
	for _, un := range w.unwatch {
		un()
	}
	w.unwatch = nil
	w.fwBack.Wait()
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
