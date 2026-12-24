package snakeyserve

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Options are what the server needs from the program around it. Open and
// Ready are called with the server's locks held: they may not call it.
type Options struct {
	// Open makes where the devices' packets go to and come from, for a
	// server with this configuration and MTU. The server closes it. Give a
	// *tun.Device as it is: a wrapper hides that it takes packets in batches.
	Open func(c *Conf, mtu int) (tunnel.Device, error)
	// Control, if set, prepares each listening socket (it keeps them
	// outside the device's own capture).
	Control func(network, address string, c syscall.RawConn) error
	// Lookup finds the address of the meeting point Krait waits at. nil:
	// the system's resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Ready, if set, says why the server may not run now. It is asked at
	// each start and by CheckReady.
	Ready func(c *Conf) error
	// Passes lets devices with Device.MayIssue give others short-lived
	// access (nil: there are none).
	Passes *Passes
	Log    *slog.Logger
}

// Passes is how the server gives out passes (package pass): devices ask at
// its own tunnel address, so Open has to make that an address of this
// device. That socket does not go through Options.Control.
type Passes struct {
	Name, Kind string // of this server, for the path a device sees
	// Next, if set, is the way on for all that a device sends through
	// this server, for passes to servers further on.
	Next      func(device netip.Addr) (*pass.Onward, error)
	MaxOnward int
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
	// Conf is what it runs with, or could not start with (nil: it is off).
	// It is not to be changed.
	Conf    *Conf `json:"-"` // it holds the server's keys
	Running bool
	Error   string
	Invite  string `json:"-"` // what connected devices are told
	// GSO and GRO say whether Mamba's UDP offload is working.
	GSO, GRO bool
	// KraitRoom is the server's room at the meeting point; KraitOnline: it
	// waits there now.
	KraitRoom   string `json:"-"` // whoever knows it may knock there
	KraitOnline bool
	Sessions    []Session // by device name
}

// Server is a snakey server; see New.
type Server struct {
	o   Options
	log *slog.Logger

	// op is held for a whole Apply, Restart, CheckReady or Close, which let go
	// of mu on the way (to stop listeners and tell sessions): two never run
	// side by side. closed: Close ran; nothing starts after it.
	op     sync.Mutex
	closed bool

	mu       sync.Mutex
	conf     *Conf  // the configuration it runs (or failed to)
	hash     string // of conf
	base     string // of what needs a restart to change (not the devices)
	stop     func()
	err      string
	allow    *auth.AllowList // the running server's, changed in place
	ep       *tunnel.Endpoint
	sessions map[tunnel.Session]Session
	offload  [2]bool
	krait    *krait.Server // nil: off
	book     *pass.Book    // the running server's passes
	endPass  func(pass.Grant)

	live   atomic.Pointer[built] // nil: not running
	invite atomic.Value          // string: the invite devices are told
}

// New makes a server that is off.
func New(o Options) *Server {
	s := &Server{o: o, log: o.Log}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s
}

// Device names the device with tunnel address a, while the server runs.
func (s *Server) Device(a netip.Addr) (string, bool) {
	b := s.live.Load()
	if b == nil {
		return "", false
	}
	d, ok := b.byAddr[a.Unmap()]
	return d.Name, ok
}

// Gateway is the server's address in the tunnel network, while it runs.
func (s *Server) Gateway() (netip.Prefix, bool) {
	b := s.live.Load()
	if b == nil {
		return netip.Prefix{}, false
	}
	return b.gw, true
}

// Apply brings the server to c: nil stops it. invite is the line connected
// devices are told, so that they follow changes ("": none). A change of the
// devices, their routes or DNS, or of the invite alone is made in place
// (connected devices get it in their session, or connect again); any other
// change restarts the server, after telling connected devices the new invite
// so they find it. started: it was started or restarted.
func (s *Server) Apply(c *Conf, invite string) (started bool, err error) {
	s.op.Lock()
	defer s.op.Unlock()
	if s.closed {
		return false, nil
	}
	return s.apply(c, invite)
}

func (s *Server) apply(c *Conf, inv string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil {
		s.halt()
		s.conf, s.hash, s.base, s.err = nil, "", "", ""
		return false, nil
	}
	cc := *c
	cc.Devices = append([]Device(nil), c.Devices...)
	c = &cc
	h, base := hashOf(c, false), hashOf(c, true)
	if s.stop != nil && s.hash == h {
		if inv != s.told() {
			s.invite.Store(inv) // the same server under another name
			s.refresh()
		}
		s.err = "" // of a change refused since, which this takes back
		return false, nil
	}
	if s.stop != nil && s.base == base {
		// A restart would cut every device off for a few seconds.
		return false, s.update(c, h, inv)
	}
	if s.stop != nil && inv != "" && inv != s.told() && len(s.sessions) > 0 {
		// Other ports, protocols or keys: connected devices take the new
		// invite first, so a regenerated key does not lock them out until
		// their owner pastes it.
		s.invite.Store(inv)
		s.refresh()
		s.mu.Unlock()
		time.Sleep(AnnounceWait)
		s.mu.Lock()
	}
	s.halt()
	s.conf, s.hash, s.base = c, h, base
	s.invite.Store(inv)
	// After a failure it is tried again at the next Apply.
	return s.begin()
}

// begin starts the server with s.conf. s.mu is held.
func (s *Server) begin() (bool, error) {
	stop, err := s.start(s.conf)
	if err != nil {
		s.err = err.Error()
		return false, fmt.Errorf("snakey server: %w", err)
	}
	s.stop, s.err = stop, ""
	return true, nil
}

// AnnounceWait is how long a restarting server gives connected devices to
// take its new invite (Mamba confirms an update within a round trip).
const AnnounceWait = time.Second

// Restart starts a server that is on again, on new sockets: where a socket
// is bound to the network's interface, after the device moved to another
// network. Devices connect again.
func (s *Server) Restart() error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conf == nil {
		return nil
	}
	s.halt()
	_, err := s.begin()
	return err
}

// CheckReady stops a running server that Options.Ready no longer lets run, and
// starts one that could not start once it can.
func (s *Server) CheckReady() {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.conf == nil {
		return
	}
	err := s.ready(s.conf)
	switch {
	case s.stop != nil && err != nil:
		s.halt()
		s.err = err.Error()
		s.log.Info("stopped", "why", err)
	case s.stop == nil && err == nil:
		if ok, _ := s.begin(); ok {
			s.log.Info("started")
		}
	}
}

func (s *Server) ready(c *Conf) error {
	if s.o.Ready == nil {
		return nil
	}
	return s.o.Ready(c)
}

// RecheckKrait looks whether the server is still at Krait's meeting point,
// and goes back at once if not: after a sleep, or when the network is back.
// Sessions go on.
func (s *Server) RecheckKrait() {
	s.mu.Lock()
	k := s.krait
	s.mu.Unlock()
	if k != nil {
		k.Recheck()
	}
}

// Close stops the server for good: nothing starts it after that.
func (s *Server) Close() {
	s.op.Lock()
	defer s.op.Unlock()
	_, _ = s.apply(nil, "")
	s.closed = true
}

// hashOf is a hash of the configuration; with base, without what can change
// while the server runs.
func hashOf(c *Conf, base bool) string {
	cc := *c
	if base {
		cc.Devices, cc.Routes, cc.DNS = nil, nil, nil
	}
	raw, _ := json.Marshal(cc)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) told() string {
	v, _ := s.invite.Load().(string)
	return v
}

// refresh hands connected devices what changed: in their session where they
// can take it, by reconnecting otherwise. s.mu is held; it is let go
// meanwhile, since session handlers take it.
func (s *Server) refresh() {
	ep := s.ep
	if ep == nil {
		return
	}
	s.mu.Unlock()
	up, cut := ep.Refresh()
	s.mu.Lock()
	if up+cut > 0 {
		s.log.Info("devices told of the change", "updated", up, "reconnecting", cut)
	}
}

// update changes the devices, their routes or DNS and the invite of the
// running server. s.mu is held.
func (s *Server) update(c *Conf, h, inv string) error {
	nb, err := c.build()
	if err != nil {
		// The running server keeps its devices.
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	old := s.live.Load()
	if err := s.allow.Replace(nb.devs); err != nil {
		s.err = err.Error()
		return fmt.Errorf("snakey server: %w", err)
	}
	s.live.Store(nb)
	s.invite.Store(inv)
	s.conf, s.hash, s.err = c, h, ""
	// Passes: those of a device that is gone or may no longer issue end, and
	// so do unused ones whose address a device now has. Guests' sessions are
	// not cut by a change of the devices otherwise: a pass serves one
	// session, and cutting it would end the pass.
	var ended []pass.Grant
	if s.book != nil {
		for _, g := range s.book.List("") {
			d, ok := nb.byName[g.Issuer]
			clash := false
			for _, a := range g.Addresses {
				_, taken := nb.byAddr[a.Addr()]
				clash = clash || taken
			}
			if !ok || !d.MayIssue || clash {
				if g, ok := s.book.Cancel(g.Issuer, g.ID); ok {
					ended = append(ended, g)
				}
			}
		}
	}
	// A device whose Mamba key changed must handshake with it again.
	var rekeyed []tunnel.Session
	for ts, se := range s.sessions {
		was, ok1 := old.byName[se.Device]
		now, ok2 := nb.byName[se.Device]
		if ok1 && ok2 && was.MambaKey != now.MambaKey {
			rekeyed = append(rekeyed, ts)
		}
	}
	end := s.endPass
	s.mu.Unlock()
	for _, g := range ended {
		end(g)
	}
	for _, ts := range rekeyed {
		ts.Close()
	}
	s.mu.Lock()
	// Devices that are gone are cut off; the others get what is new.
	s.refresh()
	s.log.Info("devices changed", "devices", len(c.Devices))
	return nil
}

// halt stops the running server. s.mu is held.
func (s *Server) halt() {
	if s.stop != nil {
		stop := s.stop
		s.stop = nil
		// Session handlers take s.mu to unregister.
		s.mu.Unlock()
		stop()
		s.mu.Lock()
	}
	s.live.Store(nil)
	s.sessions, s.ep, s.allow, s.krait, s.book, s.endPass = nil, nil, nil, nil, nil, nil
	s.offload = [2]bool{}
}

// start runs c. s.mu is held.
func (s *Server) start(c *Conf) (func(), error) {
	b, err := c.build()
	if err != nil {
		return nil, err
	}
	if err := s.ready(c); err != nil {
		return nil, err
	}
	allow, err := auth.NewAllowList(b.devs)
	if err != nil {
		return nil, err
	}
	dev, err := s.o.Open(c, b.mtu)
	if err != nil {
		return nil, err
	}
	router := tunnel.NewRouter(dev, s.log)
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
		closers = nil
	}
	fail := func(f string, a ...any) (func(), error) {
		closeAll()
		dev.Close()
		return nil, fmt.Errorf(f, a...)
	}
	// s.live is set only once every listener is up, so a server that fails
	// to start names no devices (a device that connects in the moment
	// between is refused and tries again).
	lookup := func(d auth.Device) (tunnel.Params, bool) {
		if lb := s.live.Load(); lb != nil {
			p, ok := lb.params[d.Pin]
			return p, ok
		}
		return tunnel.Params{}, false
	}
	mambaDevice := func(pub mamba.Key) (auth.Device, bool) {
		if lb := s.live.Load(); lb != nil {
			d, ok := lb.mdevs[pub]
			return d, ok
		}
		return auth.Device{}, false
	}
	ep := &tunnel.Endpoint{
		Identity: b.id,
		Allow:    allow,
		Lookup:   lookup,
		Gateways: []netip.Addr{b.gw.Addr()},
		MTU:      b.mtu,
		Shape:    shape.Default,
		Log:      s.log,
		// Guests (passes) are not told the invite.
		Invite: func(d auth.Device) string {
			if _, ok := lookup(d); !ok {
				return ""
			}
			return s.told()
		},
	}
	serve := router.Serve
	var book *pass.Book
	var ended func(pass.Grant)
	mdev := mambaDevice
	if s.o.Passes != nil {
		book, ended = s.passes(b.gw, router)
		allow.SetExtra(book.Device)
		ep.Lookup = func(d auth.Device) (tunnel.Params, bool) {
			if p, ok := lookup(d); ok {
				return p, true
			}
			return book.Params(d)
		}
		mdev = func(pub mamba.Key) (auth.Device, bool) {
			if d, ok := mambaDevice(pub); ok {
				return d, true
			}
			return book.MambaDevice(pub)
		}
		serve = book.Serve(router.Serve, ended) // a guest's pass ends with its session
	}
	stopped := false // under s.mu
	ep.Serve = func(ts tunnel.Session) error {
		from := ""
		if u := ts.Underlay(); u.IsValid() {
			from = u.String()
		}
		s.mu.Lock()
		if stopped {
			// Its handshake ended while the server stopped, which has
			// closed the sessions it knew of.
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
		return serve(ts)
	}
	go router.Run()
	if book != nil {
		quit := make(chan struct{})
		go book.Run(quit, ended)
		closers = append(closers, func() { close(quit) })
		ps, err := pass.Listen([]netip.Addr{b.gw.Addr()}, pass.DefaultPort, s.passService(book, ended).Handler())
		if err != nil {
			return fail("pass service: %w", err)
		}
		closers = append(closers, func() { ps.Close() })
	}
	// Each listens on every address of both families: Viper, Cobra and Boa
	// on one dual-stack socket, which Control sees as udp6/tcp6 (it sets the
	// IPv6 option and, on Windows, the IPv4 one too; on macOS IPV6_BOUND_IF
	// binds the whole socket, IPv4-mapped traffic included), Mamba on one
	// socket per family.
	port := strconv.Itoa(c.Port)
	if !c.NoViper {
		fast, err := transport.ListenFastWith(":"+port, b.knock, ep, b.cc, transport.FastOptions{Control: s.o.Control})
		if err != nil {
			return fail("UDP port %d (Viper): %w", c.Port, err)
		}
		closers = append(closers, func() { fast.Close() })
	}
	if c.MambaPort != 0 {
		ms, err := mamba.Listen(":"+strconv.Itoa(c.MambaPort), mamba.Config{Key: b.mkey, NoOffload: c.MambaNoOffload, Passthrough: c.Passthrough, Control: s.o.Control, Device: mdev}, ep)
		if err != nil {
			return fail("UDP port %d (Mamba): %w", c.MambaPort, err)
		}
		closers = append(closers, func() { ms.Close() })
		s.offload[0], s.offload[1] = ms.Offload()
	}
	var ks *krait.Server
	if c.Krait {
		// On any free UDP port: nothing has to know or open it. This only
		// starts it; that the meeting point cannot be reached shows in the
		// status.
		ks, err = krait.Listen(krait.Config{Meet: c.KraitMeet, STUN: c.KraitSTUN, Key: b.mkey, Passthrough: c.Passthrough,
			Control: s.o.Control, Lookup: s.o.Lookup, Device: mdev}, ep)
		if err != nil {
			return fail("Krait: %w", err)
		}
		closers = append(closers, func() { ks.Close() })
	}
	if c.CobraPort != 0 {
		cs, err := cobra.Listen(":"+strconv.Itoa(c.CobraPort), cobra.Config{Key: b.mkey, Passthrough: c.Passthrough, Control: s.o.Control, Device: mdev}, ep)
		if err != nil {
			return fail("TCP port %d (Cobra): %w", c.CobraPort, err)
		}
		closers = append(closers, func() { cs.Close() })
	}
	if c.WS {
		ln, err := (&net.ListenConfig{Control: s.o.Control}).Listen(context.Background(), "tcp", ":"+port)
		if err != nil {
			return fail("TCP port %d (Boa): %w", c.Port, err)
		}
		// Outer TLS with the server's own key and no client certificate;
		// the device proves itself in the inner session.
		tln := tls.NewListener(ln, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{b.id},
			NextProtos:   []string{"http/1.1"},
		})
		hs := &http.Server{
			Handler:           cdn.Handler(c.WSPath, ep),
			ReadHeaderTimeout: 10 * time.Second,
			// The port may be open to the internet: nobody may hold a
			// connection open between requests for long (WebSocket sessions
			// are taken over, so this does not limit them).
			IdleTimeout:    60 * time.Second,
			MaxHeaderBytes: 16 << 10,
			ErrorLog:       slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		go hs.Serve(tln)
		// Serve may not have taken the listener over yet: hs.Close alone
		// would then leave the port taken for the next start.
		closers = append(closers, func() { hs.Close(); ln.Close() })
	}
	// Up: devices are named and the session handlers find the server.
	s.live.Store(b)
	s.allow, s.ep, s.krait, s.book, s.endPass = allow, ep, ks, book, ended
	s.log.Info("listening", "network", b.gw, "port", c.Port, "viper", !c.NoViper, "boa", c.WS, "mamba_port", c.MambaPort, "gso", s.offload[0], "gro", s.offload[1],
		"krait", c.Krait, "cobra_port", c.CobraPort, "passthrough", c.Passthrough, "devices", len(b.devs))
	return func() {
		closeAll()
		// Sessions end when their transport closes; close what is left
		// (hijacked WebSocket connections outlive the HTTP server).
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
		dev.Close()
	}, nil
}

// passes makes the book of passes. Guests get free addresses of the tunnel
// network and never a configured device's keys; the lists are read live, so
// a device added later is respected.
func (s *Server) passes(gw netip.Prefix, router *tunnel.Router) (*pass.Book, func(pass.Grant)) {
	book := pass.NewBook(pass.Config{
		Networks: []netip.Prefix{gw},
		Taken: func(a netip.Addr) bool {
			_, ok := s.Device(a)
			return ok
		},
		KeyTaken: func(pin string, k mamba.Key) bool {
			lb := s.live.Load()
			if lb == nil {
				return false
			}
			_, p := lb.params[pin]
			_, m := lb.mdevs[k]
			return p || (k != mamba.Key{} && m)
		},
	})
	return book, func(g pass.Grant) {
		s.log.Info("pass ended", "guest", g.Name, "issuer", g.Issuer)
		router.Kick(g.Addresses)
	}
}

func (s *Server) passService(book *pass.Book, ended func(pass.Grant)) *pass.Service {
	p := s.o.Passes
	svc := &pass.Service{Book: book, Ended: ended, Name: p.Name, Kind: p.Kind, MaxOnward: p.MaxOnward,
		Who: func(src netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
			lb := s.live.Load()
			if lb == nil {
				return auth.Device{}, tunnel.Params{}, false, false
			}
			d, ok := lb.byAddr[src]
			if !ok {
				return auth.Device{}, tunnel.Params{}, false, false
			}
			return auth.Device{Name: d.Name, Pin: d.Pin}, lb.params[d.Pin], d.MayIssue, true
		}}
	if p.Next != nil {
		svc.Next = func(d auth.Device) (*pass.Onward, error) {
			if lb := s.live.Load(); lb != nil {
				if e, ok := lb.byName[d.Name]; ok {
					return p.Next(e.Address)
				}
			}
			return nil, pass.WhyLast
		}
	}
	return svc
}

// Passes returns the running server's passes (devices let in by another
// device, for one session).
func (s *Server) Passes() []pass.Grant {
	s.mu.Lock()
	b := s.book
	s.mu.Unlock()
	if b == nil {
		return nil
	}
	return b.List("")
}

// Status returns the server's state.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Conf: s.conf, Running: s.stop != nil, Error: s.err, Sessions: []Session{}}
	if c := s.conf; c != nil {
		st.Invite = s.told()
		if c.Krait {
			if k, err := mamba.ParseKey(c.MambaKey); err == nil {
				st.KraitRoom = krait.Room(k)
			}
			st.KraitOnline = s.krait != nil && s.krait.Online()
		}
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

// ValidMambaKey reports whether text is a Mamba key as devices show it.
func ValidMambaKey(text string) bool {
	_, err := mamba.ParseKey(text)
	return err == nil
}
