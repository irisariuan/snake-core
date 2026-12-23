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
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
)

// Options are what the server needs from the device around it.
type Options struct {
	// Handler takes the devices' connections: the engine. The server
	// only lets through what a device may reach (see dest).
	Handler capture.Handler
	// Control keeps each listening socket outside the device's own
	// capture (platform.ListenControl). nil: this device cannot run a
	// server (phones), and Apply refuses one that is on.
	Control func(network, address string, c syscall.RawConn) error
	// Resolver is where lookups sent to the server's own address go: a
	// resolver of the real network. ok false: none, the lookup is
	// refused.
	Resolver func() (netip.AddrPort, bool)
	// Lookup finds a name's address outside the capture (the meeting
	// point Krait waits at). nil: the system's resolver.
	Lookup func(ctx context.Context, host string) (netip.Addr, error)
	// Mark does what Control does, where a mark is enough (Linux): the
	// WireGuard server then uses wireguard-go's own sockets, which send
	// many packets per system call. 0: Control.
	Mark uint32
	Logf func(string, ...any)
}

// Server is the snakey server. The zero value is not usable; see New.
type Server struct {
	o   Options
	log *slog.Logger

	// op is held for a whole Apply, Rebind or Close, which let go of mu
	// on the way (to stop listeners and tell sessions): two never run
	// side by side. closed: Close ran; nothing starts after it.
	op     sync.Mutex
	closed bool
	// quit ends watch; watchOnce starts it with the first server.
	quit      chan struct{}
	watchOnce sync.Once

	mu       sync.Mutex
	conf     *config.Server // the configuration it runs (or failed to)
	hash     string         // of conf
	base     string         // of what needs a restart to change
	stop     func()
	err      string
	allow    *auth.AllowList // the running server's, changed in place
	ep       *tunnel.Endpoint
	sessions map[tunnel.Session]Session
	offload  [2]bool
	krait    *krait.Server // nil: off

	live   atomic.Pointer[built] // nil: not running
	invite atomic.Value          // string: the invite devices are told
	// inviteErr says why there is no invite (string).
	inviteErr atomic.Value
	locals
}

// locals are this computer's own addresses, which devices may not reach
// (see reach); refreshed at start, by NetworkChanged, by recheck and when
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
	return &Server{o: o, quit: make(chan struct{}), log: slog.New(slog.NewTextHandler(logWriter(o.Logf), &slog.HandlerOptions{Level: slog.LevelInfo}))}
}

// recheckEvery: how often the server looks again at this computer's
// networks, on every OS (Linux reports no network changes).
const recheckEvery = 5 * time.Second

// watch runs recheck until Close.
func (s *Server) watch() {
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-t.C:
			s.recheck()
		}
	}
}

// recheck stops a running server whose tunnel network this computer has
// joined since, and starts one that could not start (that network, no
// network yet, a port in use) once it can.
func (s *Server) recheck() {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conf == nil {
		return
	}
	gw, err := gateway(s.conf)
	if err != nil {
		return
	}
	s.refreshLocal()
	oerr := overlapsLocal(gw)
	switch {
	case s.stop != nil && oerr != nil:
		s.halt()
		s.err = oerr.Error()
		s.o.Logf("snakey server: stopped: %v", oerr)
	case s.stop == nil && oerr == nil:
		stop, err := s.start(s.conf)
		if err != nil {
			s.err = err.Error()
			return
		}
		s.stop, s.err = stop, ""
		s.o.Logf("snakey server: started")
	}
}

type logWriter func(string, ...any)

func (w logWriter) Write(p []byte) (int, error) {
	w("snakey server: %s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// Session is one connected device.
type Session struct {
	Device    string    `json:"device"`
	Transport string    `json:"transport"`
	From      string    `json:"from,omitempty"`
	Since     time.Time `json:"since"`
}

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

// Device names the device with tunnel address a, while the server runs.
func (s *Server) Device(a netip.Addr) (string, bool) {
	b := s.live.Load()
	if b == nil {
		return "", false
	}
	n, ok := b.byAddr[a.Unmap()]
	return n, ok
}

// Apply brings the server to c: nil or off stops it. A change of the
// devices, their routes or the host is made in place (connected devices
// get it in their session, or connect again); any other change restarts
// the server, after telling connected devices the new invite so they
// find it. c must have been through Fill.
func (s *Server) Apply(c *config.Server) error {
	s.op.Lock()
	defer s.op.Unlock()
	if s.closed {
		return nil
	}
	return s.apply(c)
}

func (s *Server) apply(c *config.Server) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil || !c.On {
		s.halt()
		s.conf, s.hash, s.base, s.err = nil, "", "", ""
		return nil
	}
	s.watchOnce.Do(func() { go s.watch() })
	cc := *c
	cc.Devices = append([]config.ServerDevice(nil), c.Devices...)
	cc.Routes = append([]string(nil), c.Routes...)
	cc.KraitSTUN = append([]string(nil), c.KraitSTUN...)
	c = &cc
	h, base := hashOf(c, false), hashOf(c, true)
	inv, ierr := Invite(c, c.Host)
	if ierr != nil {
		s.inviteErr.Store(ierr.Error())
	} else {
		s.inviteErr.Store("")
	}
	if s.stop != nil && s.hash == h {
		return nil
	}
	if s.stop != nil && s.base == base {
		return s.update(c, h, inv)
	}
	if s.stop != nil && inv != "" && inv != s.told() && len(s.sessions) > 0 {
		// Other ports, protocols or keys: connected devices take the
		// new invite first (Mamba confirms within a round trip), so a
		// regenerated key does not lock them out.
		s.invite.Store(inv)
		s.refresh()
		s.mu.Unlock()
		time.Sleep(announceWait)
		s.mu.Lock()
	}
	s.halt()
	s.conf, s.hash, s.base = c, h, base
	s.invite.Store(inv)
	stop, err := s.start(c)
	if err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	s.stop, s.err = stop, ""
	return nil
}

// announceWait is how long a restarting server gives connected devices to
// take its new invite.
var announceWait = time.Second

// Recheck looks whether the server is still at Krait's meeting point,
// and goes back at once if not: after a sleep, or when the network is
// back. Sessions go on.
func (s *Server) Recheck() {
	s.mu.Lock()
	k := s.krait
	s.mu.Unlock()
	if k != nil {
		k.Recheck()
	}
}

// Rebind starts a running server again on new sockets: on systems where
// a socket is bound to the network's interface (macOS, Windows), after
// the device moved to another network. Devices connect again.
func (s *Server) Rebind() error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conf == nil {
		return nil
	}
	s.halt()
	stop, err := s.start(s.conf)
	if err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	s.stop, s.err = stop, ""
	return nil
}

// Close stops the server for good: Apply and Rebind do nothing after it.
func (s *Server) Close() {
	s.op.Lock()
	defer s.op.Unlock()
	_ = s.apply(nil)
	if !s.closed {
		close(s.quit)
	}
	s.closed = true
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

func hashOf(c *config.Server, base bool) string {
	cc := *c
	// These are not this server's.
	cc.Gateway, cc.OpenVPN, cc.WireGuard, cc.AllowSleep = config.Gateway{}, config.OpenVPN{}, config.WireGuard{}, false
	if base {
		cc.Devices, cc.Routes, cc.Host = nil, nil, ""
	}
	raw, _ := json.Marshal(cc)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) told() string {
	v, _ := s.invite.Load().(string)
	return v
}

// refresh hands connected devices what changed. s.mu is held; it is let
// go meanwhile, since session handlers take it.
func (s *Server) refresh() {
	ep := s.ep
	if ep == nil {
		return
	}
	s.mu.Unlock()
	up, cut := ep.Refresh()
	s.mu.Lock()
	if up+cut > 0 {
		s.o.Logf("snakey server: devices told of the change (%d updated, %d reconnecting)", up, cut)
	}
}

// update changes the devices, routes or host of the running server.
// s.mu is held.
func (s *Server) update(c *config.Server, h, inv string) error {
	nb, err := build(c)
	if err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	old := s.live.Load()
	if old == nil || s.allow == nil {
		return errors.New("snakey server: not running")
	}
	if err := s.allow.Replace(nb.devs); err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	s.live.Store(nb)
	s.invite.Store(inv)
	s.conf, s.hash, s.err = c, h, ""
	// A device whose Mamba key changed must handshake again.
	var rekeyed []tunnel.Session
	for ts, se := range s.sessions {
		if was, ok := old.mambaOf[se.Device]; ok {
			if now, ok := nb.mambaOf[se.Device]; ok && now != was {
				rekeyed = append(rekeyed, ts)
			}
		}
	}
	if len(rekeyed) > 0 {
		s.mu.Unlock()
		for _, ts := range rekeyed {
			ts.Close()
		}
		s.mu.Lock()
	}
	// Devices that are gone are cut off; the others get their new
	// routes in their session, or connect again.
	s.refresh()
	return nil
}

// halt stops the running server. s.mu is held.
func (s *Server) halt() {
	if s.stop != nil {
		stop := s.stop
		s.stop = nil
		s.mu.Unlock()
		stop()
		s.mu.Lock()
	}
	s.live.Store(nil)
	s.sessions, s.ep, s.allow, s.krait = nil, nil, nil, nil
}

// start runs c. s.mu is held.
func (s *Server) start(c *config.Server) (func(), error) {
	if s.o.Control == nil {
		return nil, errors.New("this device cannot run a server")
	}
	b, err := build(c)
	if err != nil {
		return nil, err
	}
	// Also checked here: the file may be written by hand, and this
	// computer may have joined such a network since (recheck starts it
	// once this computer has left that network).
	if err := overlapsLocal(b.gw); err != nil {
		return nil, err
	}
	allow, err := auth.NewAllowList(b.devs)
	if err != nil {
		return nil, err
	}
	br := newBridge(b.mtu)
	stk, err := capture.New(br.dev, handler{s: s}, capture.Options{})
	if err != nil {
		br.dev.Close()
		return nil, err
	}
	router := tunnel.NewRouter(br, s.log)
	go router.Run()
	// s.live is set only once every listener is up, so a server that
	// fails to start names no devices (a device that connects in the
	// moment between is refused and tries again).
	s.refreshLocal()
	ep := &tunnel.Endpoint{
		Identity: b.id,
		Allow:    allow,
		Lookup: func(d auth.Device) (tunnel.Params, bool) {
			lb := s.live.Load()
			if lb == nil {
				return tunnel.Params{}, false
			}
			p, ok := lb.params[d.Pin]
			return p, ok
		},
		Gateways: []netip.Addr{b.gw.Addr()},
		MTU:      b.mtu,
		Shape:    shape.Default,
		Log:      s.log,
		Invite:   func(auth.Device) string { return s.told() },
	}
	stopped := false // under s.mu
	ep.Serve = func(ts tunnel.Session) error {
		from := ""
		if u := ts.Underlay(); u.IsValid() {
			from = u.String()
		}
		s.mu.Lock()
		if stopped {
			// Its handshake ended while the server stopped, which
			// has closed the sessions it knew of.
			s.mu.Unlock()
			ts.Close()
			return tunnel.ErrClosed
		}
		if s.sessions == nil {
			s.sessions = map[tunnel.Session]Session{}
		}
		s.sessions[ts] = Session{Device: ts.Peer(), Transport: ts.Transport(), From: from, Since: time.Now()}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.sessions, ts)
			s.mu.Unlock()
		}()
		return router.Serve(ts)
	}
	mambaDevice := func(pub mamba.Key) (auth.Device, bool) {
		lb := s.live.Load()
		if lb == nil {
			return auth.Device{}, false
		}
		d, ok := lb.mdevs[pub]
		return d, ok
	}

	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
		br.Close()
		stk.Close()
	}
	// Each listens on every address of both families: Viper, Cobra and
	// Boa on one dual-stack socket, which Control sees as udp6/tcp6
	// (it sets the IPv6 option and, on Windows, the IPv4 one too; on
	// macOS IPV6_BOUND_IF binds the whole socket, IPv4-mapped traffic
	// included), Mamba on one socket per family.
	port := strconv.Itoa(c.Port)
	if !c.NoViper {
		fast, err := transport.ListenFastWith(":"+port, b.knock, ep, b.cc, transport.FastOptions{Control: s.o.Control})
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("UDP port %d (Viper): %w", c.Port, err)
		}
		closers = append(closers, func() { fast.Close() })
	}
	if c.MambaPort != 0 {
		ms, err := mamba.Listen(":"+strconv.Itoa(c.MambaPort), mamba.Config{Key: b.mkey, Passthrough: c.Passthrough, Control: s.o.Control, Device: mambaDevice}, ep)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("UDP port %d (Mamba): %w", c.MambaPort, err)
		}
		closers = append(closers, func() { ms.Close() })
		gso, gro := ms.Offload()
		s.offload = [2]bool{gso, gro}
	}
	var ks *krait.Server
	if c.Krait {
		// On any free UDP port: nothing has to know or open it. This only
		// starts it; that the meeting point cannot be reached shows in
		// the status.
		var lookup func(context.Context, string) ([]netip.Addr, error)
		if s.o.Lookup != nil {
			lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
				a, err := s.o.Lookup(ctx, host)
				return []netip.Addr{a}, err
			}
		}
		ks, err = krait.Listen(krait.Config{Meet: c.KraitMeet, STUN: c.KraitSTUN, Key: b.mkey, Passthrough: c.Passthrough,
			Control: s.o.Control, Lookup: lookup, Device: mambaDevice}, ep)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("Krait: %w", err)
		}
		closers = append(closers, func() { ks.Close() })
	}
	if c.CobraPort != 0 {
		cs, err := cobra.Listen(":"+strconv.Itoa(c.CobraPort), cobra.Config{Key: b.mkey, Passthrough: c.Passthrough, Control: s.o.Control, Device: mambaDevice}, ep)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("TCP port %d (Cobra): %w", c.CobraPort, err)
		}
		closers = append(closers, func() { cs.Close() })
	}
	if c.WS {
		ln, err := (&net.ListenConfig{Control: s.o.Control}).Listen(context.Background(), "tcp", ":"+port)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("TCP port %d (Boa): %w", c.Port, err)
		}
		// Outer TLS with the server's own key and no client
		// certificate; the device proves itself in the inner session.
		tln := tls.NewListener(ln, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{b.id},
			NextProtos:   []string{"http/1.1"},
		})
		hs := &http.Server{
			Handler:           cdn.Handler(c.WSPath, ep),
			ReadHeaderTimeout: 10 * time.Second,
			// Nobody may hold a connection open between requests for
			// long (WebSocket sessions are taken over, so this does not
			// limit them).
			IdleTimeout:    60 * time.Second,
			MaxHeaderBytes: 16 << 10,
			ErrorLog:       slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		go hs.Serve(tln)
		closers = append(closers, func() { hs.Close() })
	}
	// Up: devices are named and the session handlers find the server.
	s.live.Store(b)
	s.allow, s.ep, s.krait = allow, ep, ks
	s.o.Logf("snakey server listening: network %s, Viper %v (UDP %d), Boa %v (TCP %d), Mamba %d, Krait %v, Cobra %d, %d device(s)",
		b.gw, !c.NoViper, c.Port, c.WS, c.Port, c.MambaPort, c.Krait, c.CobraPort, len(b.devs))
	return func() {
		closeListeners := closers
		closers = nil
		for i := len(closeListeners) - 1; i >= 0; i-- {
			closeListeners[i]()
		}
		// Sessions end when their transport closes; close what is
		// left (hijacked WebSocket connections outlive the HTTP server).
		s.mu.Lock()
		stopped = true
		var left []tunnel.Session
		for ts := range s.sessions {
			left = append(left, ts)
		}
		s.mu.Unlock()
		for _, ts := range left {
			ts.Close()
		}
		br.Close()
		stk.Close()
	}, nil
}

// Status returns the server's state.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Running: s.stop != nil, Error: s.err, Sessions: []Session{}}
	if c := s.conf; c != nil {
		st.On = true
		st.Port, st.Viper, st.WS, st.Mamba, st.Cobra = c.Port, !c.NoViper, c.WS, c.MambaPort, c.CobraPort
		if st.Krait = c.Krait; c.Krait {
			if k, err := mamba.ParseKey(c.MambaKey); err == nil {
				st.KraitRoom = krait.Room(k)
			}
			st.KraitOnline = s.krait != nil && s.krait.Online()
		}
		if gw, err := gateway(c); err == nil {
			st.Address = gw.String()
		}
		st.Invite = s.told()
		st.InviteError, _ = s.inviteErr.Load().(string)
		if st.Running && c.MambaPort != 0 {
			st.GSO, st.GRO = s.offload[0], s.offload[1]
		}
	}
	for _, se := range s.sessions {
		st.Sessions = append(st.Sessions, se)
	}
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].Device < st.Sessions[j].Device })
	return st
}
