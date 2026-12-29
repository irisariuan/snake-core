// Package server runs a snakey server on this device for other devices,
// as the router does: they connect with Mamba, Krait, Cobra, Viper or Boa, and
// what they send goes through this device's policies.
//
// The router hands its devices' packets to the Linux kernel (a TUN
// interface, forwarding and NAT). Here they go into a capture stack of
// this module instead (bridge), which turns them into connections for
// the engine, exactly like the device's own traffic: the engine sees the
// sending device as the app (config.App.Device, matched by device:NAME
// rules) and opens the outside connection itself. So the server needs
// no forwarding, NAT or system interface, and works the same on macOS,
// Windows and Linux. Its sockets are kept outside the device's own
// capture by Options.Control (platform.ListenControl).
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/snakeyserve"
)

// Options are what the server needs from the device around it.
type Options struct {
	// Handler takes the devices' connections: the engine. The server
	// only lets through what a device may reach (see dest), and none of
	// what Own takes.
	Handler capture.Handler
	// Control keeps each listening socket outside the device's own
	// capture (platform.ListenControl). nil: this device cannot run a
	// server (phones), and Apply refuses one that is on.
	Control func(network, address string, c syscall.RawConn) error
	// Resolver is where lookups sent to the server's own address go: a
	// resolver of the real network. ok false: none, the lookup is
	// refused.
	Resolver func() (netip.AddrPort, bool)
	// Own takes a device's TCP connections to this port of this computer
	// itself, which are refused otherwise; nil for a port that is not for
	// devices. It never goes through the engine or this computer's sockets.
	Own func(port uint16) func(net.Conn)
	// Lookup finds a name's address outside the capture (the meeting
	// point Krait waits at). nil: the system's resolver.
	Lookup func(ctx context.Context, host string) (netip.Addr, error)
	// Mark does what Control does, where a mark is enough (Linux): the
	// WireGuard server then uses wireguard-go's own sockets, which send
	// many packets per system call. 0: Control.
	Mark uint32
	Logf func(string, ...any)
}

// Server is the snakey server: that of shared/snakeyserve, with the devices'
// packets going into a capture stack. The zero value is not usable; see New.
type Server struct {
	o Options
	*snakeyserve.Server

	// quit ends watch; watchOnce starts it with the first server.
	quit                 chan struct{}
	watchOnce, closeOnce sync.Once
	// inviteErr says why there is no invite (string).
	inviteErr atomic.Value
	// confErr says why the last configuration cannot be read (string).
	confErr atomic.Value
	locals
}

// locals are this computer's own addresses, which devices may not reach
// (see reach) but for Options.Own; refreshed at start, by NetworkChanged, by recheck and when
// older than localMaxAge.
type locals struct {
	local     atomic.Pointer[ownSet]
	localBusy atomic.Bool
}

// New makes a server that is off.
func New(o Options) *Server {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	s := &Server{o: o, quit: make(chan struct{})}
	so := snakeyserve.Options{
		Open:    s.open,
		Control: func(network, address string, c syscall.RawConn) error { return s.o.Control(network, address, c) },
		Ready:   s.ready,
		Log:     slog.New(slog.NewTextHandler(logWriter(o.Logf), &slog.HandlerOptions{Level: slog.LevelInfo})),
	}
	if o.Lookup != nil {
		so.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			a, err := o.Lookup(ctx, host)
			return []netip.Addr{a}, err
		}
	}
	s.Server = snakeyserve.New(so)
	return s
}

// ready says why the server cannot run now. The network is also checked
// here: the file may be written by hand, and this computer may have joined
// such a network since (watch starts the server once this computer has
// left that network).
func (s *Server) ready(c *snakeyserve.Conf) error {
	if s.o.Control == nil {
		return errors.New("this device cannot run a server")
	}
	s.refreshLocal()
	return overlapsLocal(c.Address)
}

// open makes a capture stack and the bridge to it.
func (s *Server) open(_ *snakeyserve.Conf, mtu int) (tunnel.Device, error) {
	br := newBridge(mtu)
	stk, err := capture.New(br.dev, handler{s: s}, capture.Options{})
	if err != nil {
		br.dev.Close()
		return nil, err
	}
	br.stack = stk
	return br, nil
}

// recheckEvery: how often the server looks again at this computer's
// networks, on every OS (Linux reports no network changes).
const recheckEvery = 5 * time.Second

// watch has the server looked at until Close: it stops while this computer
// is on its tunnel network, and one that could not start (that network, no
// network yet, a port in use) starts once it can.
func (s *Server) watch() {
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-t.C:
			s.Server.CheckReady()
		}
	}
}

type logWriter func(string, ...any)

func (w logWriter) Write(p []byte) (int, error) {
	w("snakey server: %s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// Session is one connected device.
type Session = snakeyserve.Session

// Status is the server's state.
type Status struct {
	On      bool   `json:"on"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// Invite is the line devices are set up with ("" without a host;
	// InviteError says why).
	Invite      string `json:"invite,omitempty"`
	InviteError string `json:"invite_error,omitempty"`
	Address     string `json:"address,omitempty"`
	Port        int    `json:"port,omitempty"`
	Viper       bool   `json:"viper,omitempty"`
	WS          bool   `json:"ws,omitempty"`
	Mamba       int    `json:"mamba_port,omitempty"`
	Cobra       int    `json:"cobra_port,omitempty"`
	Krait       bool   `json:"krait"` // always there: apps see whether this helper has Krait
	// KraitRoom is the server's room at the meeting point, which may
	// serve only rooms it was told of; KraitOnline: it waits there now, so
	// devices can find it.
	KraitRoom   string `json:"krait_room,omitempty"`
	KraitOnline bool   `json:"krait_online,omitempty"`
	// GSO and GRO: Mamba's UDP offload works (Linux).
	GSO      bool      `json:"gso,omitempty"`
	GRO      bool      `json:"gro,omitempty"`
	Sessions []Session `json:"sessions"`
}

// CannotRun: this device cannot run a server (no Options.Control).
func (s *Server) CannotRun() bool { return s.o.Control == nil }

// Apply brings the server to c: nil or off stops it (snakeyserve.Server.
// Apply). c must have been through Fill.
func (s *Server) Apply(c *config.Server) error {
	s.confErr.Store("")
	if c == nil || !c.On {
		_, err := s.Server.Apply(nil, "")
		return err
	}
	s.watchOnce.Do(func() { go s.watch() })
	inv, ierr := Invite(c, c.Host)
	if ierr != nil {
		s.inviteErr.Store(ierr.Error())
	} else {
		s.inviteErr.Store("")
	}
	conf, err := confOf(c)
	if err != nil {
		// One that runs goes on as it was, like after any change of the
		// devices that cannot be made; an older one that could not start
		// is not to start later.
		if !s.Server.Status().Running {
			s.Server.Apply(nil, "")
		}
		s.confErr.Store(err.Error())
		return fmt.Errorf("snakey server: %w", err)
	}
	_, err = s.Server.Apply(conf, inv)
	return err
}

// Recheck looks whether the server is still at Krait's meeting point.
func (s *Server) Recheck() { s.RecheckKrait() }

// Rebind starts a running server again on new sockets (macOS, Windows).
func (s *Server) Rebind() error { return s.Restart() }

// Close stops the server for good: Apply and Rebind do nothing after it.
func (s *Server) Close() {
	s.Server.Close()
	s.closeOnce.Do(func() { close(s.quit) })
}

// NetworkChanged looks at this computer's own addresses again (devices
// may not reach them).
func (s *Server) NetworkChanged() { s.refreshLocal() }

// localMaxAge: how long the list of this computer's addresses is
// trusted. Addresses also change without a network change (a new
// DHCP lease, a VM bridge, another VPN), and Linux reports no network
// changes at all.
const localMaxAge = 3 * time.Second

// ownSet is this computer's addresses at a time; ok is false when they
// could not be read (then isLocal fails closed).
type ownSet struct {
	at    time.Time
	addrs map[netip.Addr]bool
	ok    bool
}

// refreshLocal reads this computer's addresses again. A failed read
// keeps the previous list.
func (s *locals) refreshLocal() {
	m, err := ownAddrs()
	now := time.Now()
	if err != nil {
		if old := s.local.Load(); old != nil && old.ok {
			s.local.Store(&ownSet{at: now, addrs: old.addrs, ok: true})
			return
		}
		s.local.Store(&ownSet{at: now})
		return
	}
	s.local.Store(&ownSet{at: now, addrs: m, ok: true})
}

// isKnownLocal is isLocal for what is let in rather than refused: an unreadable
// list makes no address this computer's.
func (s *locals) isKnownLocal(a netip.Addr) bool {
	if !s.isLocal(a) {
		return false
	}
	own := s.local.Load()
	return own != nil && own.ok && own.addrs[a.Unmap()]
}

// isLocal tells whether a belongs to this computer. It fails closed: an
// unknown list counts every address as this computer's.
func (s *locals) isLocal(a netip.Addr) bool {
	cur := s.local.Load()
	if cur == nil || time.Since(cur.at) > localMaxAge {
		if s.localBusy.CompareAndSwap(false, true) {
			s.refreshLocal()
			s.localBusy.Store(false)
		}
		if c := s.local.Load(); c != nil {
			cur = c
		}
	}
	if cur == nil || !cur.ok {
		return true
	}
	return cur.addrs[a]
}

// Own tells whether a is one of this computer's addresses or of the helper's
// own virtual networks: a device must not be led there either (reach). It
// fails closed as isLocal does.
func (s *Server) Own(a netip.Addr) bool {
	a = a.Unmap()
	return platform.Addr4.Masked().Contains(a) || platform.Addr6.Masked().Contains(a) || s.isLocal(a)
}

// interfaceAddrs lists this computer's addresses; tests replace it.
var interfaceAddrs = net.InterfaceAddrs

// ownAddrs are the addresses of this computer's interfaces.
func ownAddrs() (map[netip.Addr]bool, error) {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil, err
	}
	m := map[netip.Addr]bool{}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			m[p.Addr().Unmap()] = true
		}
	}
	return m, nil
}

// Status returns the server's state.
func (s *Server) Status() Status {
	in := s.Server.Status()
	st := Status{Running: in.Running, Error: in.Error, Sessions: in.Sessions}
	if c := in.Conf; c != nil {
		st.On = true
		st.Port, st.Viper, st.WS, st.Mamba, st.Cobra, st.Krait = c.Port, !c.NoViper, c.WS, c.MambaPort, c.CobraPort, c.Krait
		st.KraitRoom, st.KraitOnline = in.KraitRoom, in.KraitOnline
		st.Address, st.Invite = c.Address.String(), in.Invite
		st.InviteError, _ = s.inviteErr.Load().(string)
		st.GSO, st.GRO = in.GSO, in.GRO
	}
	if e, _ := s.confErr.Load().(string); e != "" {
		st.On, st.Error = true, e
	}
	return st
}
