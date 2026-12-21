// Package gateway runs gateway mode: devices without the app (a TV, a
// games console) set this computer's address as their gateway and the
// helper's DNS address (platform.DNS4) as their DNS server. The system
// forwards their packets into the capture (platform.Forwarder), and the
// engine treats each connection like one of this computer's, named as
// the device it came from (config.App.Device), so device:NAME rules
// pick its policy.
//
// While it is on, the engine also refuses connections from sources that
// are on none of this computer's networks (Stranger): forwarded packets
// from far away may not use this computer's tunnels.
package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
)

// Options are what a Gateway needs.
type Options struct {
	// Forwarder is the system's forwarding (nil: this computer cannot
	// be a gateway).
	Forwarder platform.Forwarder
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
	all   []netip.Prefix // every network this computer is on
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
	closed  bool
	quit    chan struct{}
	once    sync.Once
	v       atomic.Pointer[view]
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
func (g *Gateway) NetworkChanged() {
	g.op.Lock()
	defer g.op.Unlock()
	if !g.closed {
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
			g.NetworkChanged()
		}
	}
}

// stopLocked stops forwarding and answers no device. g.op is held.
func (g *Gateway) stopLocked(why string) {
	g.v.Store(nil)
	if g.lan != "" && g.o.Forwarder != nil {
		if err := g.o.Forwarder.Forward(""); err != nil {
			g.o.Logf("gateway: %v", err)
		}
	}
	g.lan, g.addr, g.network, g.err = "", netip.Addr{}, netip.Prefix{}, why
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
	lan := g.conf.Interface
	if lan == "" {
		real, err := fw.RealInterface()
		if err != nil {
			g.stopLocked("no network: " + err.Error())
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
	v := &view{own: map[netip.Addr]bool{}, names: map[netip.Addr]string{}}
	var addr netip.Addr
	var network netip.Prefix
	for name, ps := range ifs {
		for _, p := range ps {
			v.own[p.Addr()] = true
			v.all = append(v.all, p.Masked())
			if name == lan && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				v.lan = append(v.lan, p.Masked())
				if !addr.IsValid() {
					addr, network = p.Addr(), p.Masked()
				}
			}
		}
	}
	if _, ok := ifs[lan]; !ok {
		g.stopLocked(fmt.Sprintf("there is no interface %s", lan))
		return errors.New(g.err)
	}
	if len(v.lan) == 0 {
		g.stopLocked(fmt.Sprintf("%s has no IPv4 address", lan))
		return errors.New(g.err)
	}
	for _, d := range g.conf.Devices {
		if a, err := netip.ParseAddr(d.Address); err == nil {
			v.names[a] = d.Name
		}
	}
	if lan != g.lan {
		if err := fw.Forward(lan); err != nil {
			g.stopLocked(err.Error())
			return fmt.Errorf("gateway: %w", err)
		}
		if g.lan != "" {
			g.o.Logf("gateway: devices now on %s", lan)
		}
		g.lan = lan
	}
	g.addr, g.network, g.err = addr, network, ""
	g.v.Store(v)
	return nil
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

// Stranger tells whether a source address is on none of this
// computer's networks while gateway mode runs: forwarded from far away.
func (g *Gateway) Stranger(a netip.Addr) bool {
	v := g.v.Load()
	if v == nil {
		return false
	}
	a = a.Unmap()
	if v.own[a] {
		return false
	}
	for _, p := range v.all {
		if p.Contains(a) {
			return false
		}
	}
	return true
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
