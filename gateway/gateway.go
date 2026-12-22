// Package gateway runs gateway mode: devices without the app (a TV, a
// games console) set this computer's address as their gateway and the
// helper's DNS address (platform.DNS4) as their DNS server. The system
// forwards their packets into the capture (platform.Forwarder), and the
// engine treats each connection like one of this computer's, named as
// the device it came from (config.App.Device), so device:NAME rules
// pick its policy.
//
// While it is on, the engine also refuses connections from sources that
// are neither this computer's nor on the devices' network (Stranger).
// Following the real network (no interface chosen), it runs only on the
// network it was switched on at (config.Gateway.Home).
package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
)

// Forwarder is the system's forwarding as gateway mode uses it: one
// interface at a time (platform.ForwardPart).
type Forwarder interface {
	// Forward forwards lan's devices on nets into the capture ("":
	// stops); see platform.Forwarder.
	Forward(lan string, nets []netip.Prefix) error
	// RefusesReal is why devices on lan cannot be forwarded when lan is
	// the real network's interface (Windows), nil when they can.
	RefusesReal(lan string) error
	RealInterface() (string, error)
	RealRouter() (netip.Addr, string, error)
}

// Options are what a Gateway needs.
type Options struct {
	// Forwarder is the system's forwarding (nil: this computer cannot
	// be a gateway).
	Forwarder Forwarder
	Logf      func(string, ...any)
}

// Status is gateway mode's state, for the apps.
type Status struct {
	On      bool   `json:"on"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// Interface is the interface the devices are on.
	Interface string `json:"interface,omitempty"`
	// Address is what devices set as their gateway (router): this
	// computer's address there. DNS is what they set as their DNS
	// server. Network is the network they must be on.
	Address string `json:"address,omitempty"`
	DNS     string `json:"dns"`
	Network string `json:"network,omitempty"`
}

// view is what the engine's questions are answered from; it is
// replaced whole.
type view struct {
	lan   []netip.Prefix // the devices' interface's IPv4 networks
	own   map[netip.Addr]bool
	names map[netip.Addr]string
}

// Gateway is gateway mode. Its methods are safe for concurrent use.
type Gateway struct {
	o Options
	// op orders Apply, Close and the periodic look (watch).
	op      sync.Mutex
	conf    config.Gateway
	lan     string // the interface forwarding is on, "" when off
	addr    netip.Addr
	network netip.Prefix
	err     string
	// verified: the home network's router was seen by its hardware
	// address, and nothing has changed since.
	verified bool
	closed   bool
	quit     chan struct{}
	once     sync.Once
	v        atomic.Pointer[view]
}

// lookEvery: how often the networks are looked at again (addresses and
// the real network change; Linux reports no changes).
const lookEvery = 5 * time.Second

// New makes a Gateway, off.
func New(o Options) *Gateway {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return &Gateway{o: o, quit: make(chan struct{})}
}

// CannotRun: this computer cannot be a gateway.
func (g *Gateway) CannotRun() bool { return g.o.Forwarder == nil }

// Apply switches gateway mode to c.
func (g *Gateway) Apply(c config.Gateway) error {
	g.op.Lock()
	defer g.op.Unlock()
	if g.closed {
		return nil
	}
	c.Devices = append([]config.GatewayDevice(nil), c.Devices...)
	g.conf = c
	if c.On {
		g.once.Do(func() { go g.watch() })
	}
	return g.lookLocked()
}

// Close stops gateway mode for good.
func (g *Gateway) Close() {
	g.op.Lock()
	defer g.op.Unlock()
	if g.closed {
		return
	}
	g.stopLocked("")
	g.closed = true
	close(g.quit)
}

// NetworkChanged looks at the networks again at once.
func (g *Gateway) NetworkChanged() { g.look(true) }

func (g *Gateway) look(changed bool) {
	g.op.Lock()
	defer g.op.Unlock()
	if !g.closed {
		g.verified = g.verified && !changed
		g.lookLocked()
	}
}

func (g *Gateway) watch() {
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		select {
		case <-g.quit:
			return
		case <-t.C:
			g.look(false)
		}
	}
}

// stopLocked stops forwarding and answers no device. g.op is held.
func (g *Gateway) stopLocked(why string) {
	// Forwarding stops first: until then the engine still names the
	// devices and refuses strangers.
	if g.lan != "" && g.o.Forwarder != nil {
		if err := g.o.Forwarder.Forward("", nil); err != nil {
			g.o.Logf("gateway: %v", err)
		}
	}
	g.v.Store(nil)
	g.lan, g.addr, g.network, g.err = "", netip.Addr{}, netip.Prefix{}, why
	g.verified = false
}

// interfaces lists the interfaces and their addresses; tests replace it.
var interfaces = func() (map[string][]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	m := map[string][]netip.Prefix{}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				m[ifc.Name] = append(m[ifc.Name], netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
			}
		}
	}
	return m, nil
}

// lookLocked brings forwarding and the view in line with the
// configuration and the networks of now. g.op is held.
func (g *Gateway) lookLocked() error {
	if !g.conf.On {
		g.stopLocked("")
		return nil
	}
	fw := g.o.Forwarder
	if fw == nil {
		g.stopLocked("this computer cannot be a gateway")
		return errors.New(g.err)
	}
	real, rerr := fw.RealInterface()
	lan := g.conf.Interface
	if lan == "" {
		if rerr != nil {
			g.stopLocked("no network: " + rerr.Error())
			return errors.New(g.err)
		}
		lan = real
	}
	ifs, err := interfaces()
	if err != nil {
		// Keep what runs: the addresses could not be read this time.
		if g.v.Load() != nil {
			return nil
		}
		g.stopLocked(err.Error())
		return err
	}
	if _, ok := ifs[lan]; !ok {
		g.stopLocked(fmt.Sprintf("there is no interface %s", lan))
		return errors.New(g.err)
	}
	v, addr, network := makeView(ifs, lan, g.conf.Devices)
	if len(v.lan) == 0 {
		g.stopLocked(fmt.Sprintf("%s has no IPv4 address", lan))
		return errors.New(g.err)
	}
	// On the real network's interface, gateway mode stays on the network
	// it was switched on at: on another (a café's), the people there may
	// not use this computer's tunnels.
	// (Also when that interface was chosen by name.)
	if rerr == nil && lan == real {
		if err := fw.RefusesReal(lan); err != nil {
			g.stopLocked(err.Error())
			return fmt.Errorf("gateway: %w", err)
		}
		if g.conf.Home == nil {
			g.stopLocked("no home network is recorded: switch gateway mode off and on again")
			return errors.New(g.err)
		}
		here, err := g.hereLocked(network)
		if g.conf.Home.MAC == "" {
			g.stopLocked("the home network was recorded without its router's address: switch gateway mode off and on again")
			return errors.New(g.err)
		}
		if err == nil && here.MAC == "" && !(g.verified && g.lan == lan && g.network == network) {
			// Another network can have the same numbers. While it runs
			// and nothing changed, a moment without the router's
			// address is no reason to stop.
			g.stopLocked("paused: waiting for the router to answer, to tell whether this is the network gateway mode was switched on at")
			return nil
		}
		if err != nil || !SameHome(g.conf.Home, here) {
			g.stopLocked(fmt.Sprintf("paused: this is not the network gateway mode was switched on at (%s)", g.conf.Home.Network))
			return nil
		}
		g.verified = g.verified || here.MAC != ""
	} else {
		g.verified = false
	}
	// The view first: forwarded packets find their devices named and
	// strangers refused from the first one on.
	if lan != g.lan && g.lan != "" {
		g.o.Logf("gateway: devices now on %s", lan)
	}
	g.v.Store(v)
	if err := fw.Forward(lan, v.lan); err != nil {
		g.lan = lan // so that stopLocked undoes what Forward did
		g.stopLocked(err.Error())
		return fmt.Errorf("gateway: %w", err)
	}
	g.lan, g.addr, g.network, g.err = lan, addr, network, ""
	return nil
}

// makeView is what the engine's questions are answered from, for the
// devices on lan.
func makeView(ifs map[string][]netip.Prefix, lan string, devs []config.GatewayDevice) (*view, netip.Addr, netip.Prefix) {
	v := &view{own: map[netip.Addr]bool{}, names: map[netip.Addr]string{}}
	var addr netip.Addr
	var network netip.Prefix
	for name, ps := range ifs {
		for _, p := range ps {
			v.own[p.Addr()] = true
			if name == lan && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				v.lan = append(v.lan, p.Masked())
				if !addr.IsValid() {
					addr, network = p.Addr(), p.Masked()
				}
			}
		}
	}
	for _, d := range devs {
		if a, err := netip.ParseAddr(d.Address); err == nil {
			v.names[a] = d.Name
		}
	}
	return v, addr, network
}

// hereLocked describes the real network of now. g.op is held.
func (g *Gateway) hereLocked(network netip.Prefix) (*config.GatewayHome, error) {
	router, mac, err := g.o.Forwarder.RealRouter()
	if err != nil {
		return nil, err
	}
	return &config.GatewayHome{Network: network.String(), Router: router.String(), MAC: mac}, nil
}

// ErrRouterSilent: the real network's router did not tell its hardware
// address, so the network cannot be told from others.
var ErrRouterSilent = errors.New("the network's router does not answer: try again")

// Here describes the real network of now, to record as the home
// network when gateway mode is switched on.
func (g *Gateway) Here() (*config.GatewayHome, error) {
	g.op.Lock()
	defer g.op.Unlock()
	fw := g.o.Forwarder
	if fw == nil {
		return nil, errors.New("this computer cannot be a gateway")
	}
	lan, err := fw.RealInterface()
	if err != nil {
		return nil, err
	}
	ifs, err := interfaces()
	if err != nil {
		return nil, err
	}
	_, _, network := makeView(ifs, lan, nil)
	if !network.IsValid() {
		return nil, fmt.Errorf("%s has no IPv4 address", lan)
	}
	here, err := g.hereLocked(network)
	if err == nil && here.MAC == "" {
		// Any network of the same numbers would be home.
		return nil, ErrRouterSilent
	}
	return here, err
}

// OnReal: lan is the interface of the real network.
func (g *Gateway) OnReal(lan string) bool {
	if g.o.Forwarder == nil {
		return false
	}
	real, err := g.o.Forwarder.RealInterface()
	return err == nil && lan == real
}

// SameHome tells whether here is the home network: the same network
// and router, and the same router hardware where it is known now.
func SameHome(home, here *config.GatewayHome) bool {
	if home == nil || here == nil {
		return false
	}
	return home.Network == here.Network && home.Router == here.Router &&
		(here.MAC == "" || strings.EqualFold(home.MAC, here.MAC))
}

// Device names the gateway device a source address belongs to.
func (g *Gateway) Device(a netip.Addr) (string, bool) {
	v := g.v.Load()
	if v == nil {
		return "", false
	}
	a = a.Unmap()
	if v.own[a] {
		return "", false
	}
	for _, p := range v.lan {
		if p.Contains(a) {
			if n, ok := v.names[a]; ok {
				return n, true
			}
			return a.String(), true
		}
	}
	return "", false
}

// Stranger tells whether a source address may not use this computer
// while gateway mode runs: neither this computer's own nor on the
// devices' network (forwarded from elsewhere). Containers and virtual
// machines that reach the capture through NAT carry this computer's
// address. running: gateway mode runs (else nobody is a stranger).
func (g *Gateway) Stranger(a netip.Addr) (stranger, running bool) {
	v := g.v.Load()
	if v == nil {
		return false, false
	}
	a = a.Unmap()
	if v.own[a] {
		return false, true
	}
	for _, p := range v.lan {
		if p.Contains(a) {
			return false, true
		}
	}
	return true, true
}

// Status is gateway mode's state.
func (g *Gateway) Status() Status {
	g.op.Lock()
	defer g.op.Unlock()
	st := Status{On: g.conf.On, Running: g.v.Load() != nil, Error: g.err, Interface: g.lan, DNS: platform.DNS4.String()}
	if g.addr.IsValid() {
		st.Address, st.Network = g.addr.String(), g.network.String()
	}
	return st
}
