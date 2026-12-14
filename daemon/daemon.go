// Package daemon is the background helper: it owns the virtual
// interface, runs the tunnels and the engine, and serves the local API
// the apps' user interfaces talk to.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/wg"
)

// Version is set at build time.
var Version = "dev"

// Daemon is a running core.
type Daemon struct {
	path string
	sys  platform.System
	eng  *engine.Engine
	cap  *capture.Stack
	logf func(string, ...any)

	// applying is held for a whole apply, so two never interleave;
	// mu is only held for short reads and swaps, so status calls do not
	// wait while tunnels connect.
	applying sync.Mutex

	mu      sync.Mutex
	cfg     *config.Config
	tunnels map[string]running
	errs    map[string]string // tunnel id -> why it is not running
	home    HomeStatus
	closed  bool // Close ran: no tunnel may be added after it

	homeKick chan struct{}
	direct   directs // direct paths to router policies' far servers (direct.go)

	resolverTurn atomic.Uint32 // which of the host's resolvers is asked next
}

// Start loads the configuration at path and starts routing through sys.
func Start(path string, sys platform.System, logf func(string, ...any)) (*Daemon, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	d := &Daemon{path: path, sys: sys, logf: logf, eng: engine.New(sys), tunnels: map[string]running{}, errs: map[string]string{},
		home: HomeStatus{State: HomeOff, Policies: []router.Policy{}}, homeKick: make(chan struct{}, 1)}
	if rs, ok := sys.(platform.ResolverSource); ok {
		d.eng.SetResolvers([]netip.Addr{platform.DNS4, platform.DNS6}, rs.Resolvers)
	}
	d.apply(cfg)
	if d.cap, err = capture.New(sys.Device(), d.eng, capture.Options{}); err != nil {
		d.closeTunnels()
		return nil, err
	}
	return d, nil
}

// Done is closed when the capture stopped.
func (d *Daemon) Done() <-chan struct{} { return d.cap.Done() }

// Close stops everything and removes the routes.
func (d *Daemon) Close() {
	d.stopDirects()
	d.sys.Close()
	d.cap.Close()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.closeTunnels()
}

func (d *Daemon) closeTunnels() {
	for id, t := range d.tunnels {
		t.Close()
		delete(d.tunnels, id)
	}
}

// Config returns the current configuration.
func (d *Daemon) Config() *config.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

// SetConfig validates, saves and applies a configuration.
func (d *Daemon) SetConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(d.path); err != nil {
		return err
	}
	d.apply(cfg)
	return nil
}

// apply restarts the tunnels the configuration uses and swaps the
// policies in. A tunnel that cannot start is reported in Status; its
// policies then fall back or block as their kill switch says.
//
// The old tunnels are closed first (a WireGuard key or an OpenVPN login
// used twice at once confuses the server), the new policies apply at
// once with no tunnel usable, and the tunnels are opened side by side
// without holding d.mu, so Status, Config and Records answer while they
// connect.
func (d *Daemon) apply(cfg *config.Config) {
	d.applying.Lock()
	defer d.applying.Unlock()

	// The device's own tunnels run in connected mode too: they carry
	// the traffic whenever the device is not at home.
	ids := used(cfg)
	d.mu.Lock()
	old := d.tunnels
	d.tunnels = map[string]running{}
	d.errs = map[string]string{}
	for _, id := range ids {
		d.errs[id] = "starting"
	}
	d.cfg = cfg
	d.eng.Set(decide.New(cfg, nil), map[string]engine.Tunnel{})
	// Until the network was looked at with this configuration, the
	// device counts as away: its own tunnels and kill switches apply.
	d.eng.SetHome("", nil)
	d.home = HomeStatus{State: HomeOff, Policies: []router.Policy{}}
	if cfg.WatchesRouters() {
		d.home.State = HomeAway
	}
	d.mu.Unlock()
	for _, t := range old {
		t.Close()
	}

	type result struct {
		id  string
		tun running
		err error
	}
	results := make(chan result, len(ids))
	for _, id := range ids {
		t, _ := cfg.Tunnel(id)
		go func() {
			if !t.Enabled {
				results <- result{id: id, err: errors.New("switched off")}
				return
			}
			var r result
			r.id = id
			r.tun, r.err = d.open(t)
			if r.err != nil && t.Enabled {
				d.logf("tunnel %s: %v", id, r.err)
			}
			results <- r
		}()
	}
	tunnels := map[string]running{}
	errs := map[string]string{}
	live := map[string]engine.Tunnel{}
	for range ids {
		r := <-results
		if r.err != nil {
			errs[r.id] = r.err.Error()
			continue
		}
		tunnels[r.id] = r.tun
		live[r.id] = r.tun
	}
	d.mu.Lock()
	if d.closed {
		// Close ran while the tunnels connected: drop them.
		d.mu.Unlock()
		for _, t := range tunnels {
			t.Close()
		}
		return
	}
	d.tunnels, d.errs = tunnels, errs
	d.eng.Set(decide.New(cfg, nil), live)
	d.kickHome()
	d.mu.Unlock()
}

// open starts one tunnel of the configuration.
func (d *Daemon) open(t config.Tunnel) (running, error) {
	logf := func(f string, a ...any) { d.logf("tunnel "+t.ID+": "+f, a...) }
	switch t.Type {
	case config.TypeWireGuard:
		return d.openWireGuard(t, logf)
	case config.TypeOpenVPN:
		return d.openOpenVPN(t, logf)
	case config.TypeSnakey:
		return d.openSnakey(t, logf)
	}
	return nil, fmt.Errorf("unknown tunnel type %q", t.Type)
}

// ErrNotUsed: a restart of a tunnel that no policy uses now (it is not
// running, so there is nothing to restart).
var ErrNotUsed = errors.New("no policy uses this tunnel now, so it is not running")

// ErrSwitchedOff: a restart of a tunnel that is switched off.
var ErrSwitchedOff = errors.New("this tunnel is switched off; switch it on to start it")

// ErrClosed: the helper is shutting down.
var ErrClosed = errors.New("Snake is shutting down")

// RestartTunnel closes one tunnel and opens it again with a new
// session, leaving the others alone. While it reconnects, its status
// says "restarting" and the policies' kill switch settings decide what
// happens to its traffic, as when a tunnel drops.
func (d *Daemon) RestartTunnel(id string) error {
	d.applying.Lock()
	defer d.applying.Unlock()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrClosed
	}
	cfg := d.cfg
	t, ok := cfg.Tunnel(id)
	if !ok {
		d.mu.Unlock()
		return fmt.Errorf("no tunnel %q", id)
	}
	if !slices.Contains(used(cfg), id) {
		d.mu.Unlock()
		return ErrNotUsed
	}
	if !t.Enabled {
		d.mu.Unlock()
		return ErrSwitchedOff
	}
	old := d.tunnels[id]
	delete(d.tunnels, id)
	d.errs[id] = "restarting"
	d.eng.Set(decide.New(cfg, nil), d.liveLocked())
	d.kickHome()
	d.mu.Unlock()
	if old != nil {
		old.Close()
	}
	d.logf("tunnel %s: restarting", id)
	tun, err := d.open(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		if tun != nil {
			tun.Close()
		}
		return ErrClosed
	}
	if d.cfg != cfg {
		// A new configuration came meanwhile (it waits for applying,
		// so this does not happen; kept as a guard).
		if tun != nil {
			tun.Close()
		}
		return nil
	}
	if err != nil {
		d.logf("tunnel %s: %v", id, err)
		d.errs[id] = err.Error()
	} else {
		delete(d.errs, id)
		d.tunnels[id] = tun
	}
	d.eng.Set(decide.New(cfg, nil), d.liveLocked())
	d.kickHome()
	return err
}

func (d *Daemon) liveLocked() map[string]engine.Tunnel {
	live := map[string]engine.Tunnel{}
	for id, t := range d.tunnels {
		live[id] = t
	}
	return live
}

// used lists the tunnels enabled policies name, in a stable order.
func used(cfg *config.Config) []string {
	seen := map[string]bool{}
	add := func(id string) {
		if _, ok := cfg.Tunnel(id); ok {
			seen[id] = true
		}
	}
	for _, p := range cfg.Policies {
		p = cfg.Effective(p)
		if !p.Enabled {
			continue
		}
		// Every place's action: a tunnel the policy may need anywhere
		// is kept up, so moving between networks does not wait for it.
		places := []config.Place{cfg.PlaceOf(p, "")}
		for _, r := range cfg.Routers {
			places = append(places, cfg.PlaceOf(p, r.Key))
		}
		for _, pl := range places {
			switch pl.Action {
			case config.ActionTunnel:
				for _, id := range p.Tunnels {
					add(id)
				}
			case config.ActionVia:
				if r, ok := cfg.SavedRouter(pl.Via); ok && r.Tunnel != "" {
					add(r.Tunnel)
				}
				if p.ViaFallback != config.FallbackBlock {
					for _, id := range p.Tunnels {
						add(id)
					}
				}
			}
		}
	}
	if cfg.OtherDNS != "" {
		add(cfg.OtherDNS)
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// TunnelStatus is one tunnel's state.
type TunnelStatus struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// Protocol is the snake a connected snakey tunnel uses (Mamba,
	// Viper or Boa).
	Protocol      string     `json:"protocol,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
}

// Status is the daemon's state.
type Status struct {
	Version string `json:"version"`
	// Running: traffic is being routed. false where the app can have
	// the core stopped (phones, see Offline).
	Running bool `json:"running"`
	// Build is the SHA-256 of the helper's program file (see Build).
	Build     string         `json:"build,omitempty"`
	Mode      string         `json:"mode"`
	Interface string         `json:"interface"`
	Tunnels   []TunnelStatus `json:"tunnels"`
	Home      HomeStatus     `json:"home"`
	// Directs are this device's own sessions with the far servers of
	// router policies, on passes from the router (direct.go).
	Directs []DirectStatus `json:"directs,omitempty"`
	// OpenVPN says whether this build of the helper carries the OpenVPN
	// library; without it an OpenVPN tunnel reports an error.
	OpenVPN bool `json:"openvpn"`
	// Snakey says that this helper can make and run snakey tunnels.
	Snakey bool `json:"snakey"`
	// Stopped: the helper runs but does not route (Switch).
	Stopped bool `json:"stopped,omitempty"`
	// Paused is the running pause (nil: not paused). Until is absent for
	// a pause that lasts until resumed.
	Paused *PauseStatus `json:"paused,omitempty"`
	// Profile is the profile running now (nil: every policy runs).
	Profile     *ProfileStatus `json:"profile,omitempty"`
	Stats       engine.Stats   `json:"stats"`
	Unsupported []string       `json:"unsupported,omitempty"`
}

// PauseStatus describes a pause of routing.
type PauseStatus struct {
	Until *time.Time `json:"until,omitempty"`
}

// Pause makes every connection and lookup go out directly, as if Snake
// were off, for d (0: until Resume). Tunnels stay connected, so resuming
// is immediate.
func (d *Daemon) Pause(dur time.Duration) {
	p := engine.Pause{On: true}
	if dur > 0 {
		p.Until = time.Now().Add(dur)
	}
	d.eng.SetPause(p)
	if dur > 0 {
		d.logf("routing paused for %s", dur)
	} else {
		d.logf("routing paused until resumed")
	}
}

// Resume ends a pause.
func (d *Daemon) Resume() {
	if _, on := d.eng.Paused(); on {
		d.logf("routing resumed")
	}
	d.eng.SetPause(engine.Pause{})
}

// ProfileStatus names the running profile and why it runs: "picked"
// (by hand), "router" (linked to this network's router) or "default".
type ProfileStatus struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Why  string `json:"why"`
}

// Status reports the tunnels and totals.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{Version: Version, Running: true, Build: Build(), Mode: d.cfg.Mode, Interface: d.sys.Name(), Stats: d.eng.Stats(), Tunnels: []TunnelStatus{}, OpenVPN: ovpn.Available, Snakey: d.snakeyWorks(), Home: d.home}
	if ds := d.Directs(); len(ds) > 0 {
		s.Directs = ds
	}
	at := ""
	if d.home.State == HomeAt {
		at = d.home.Key
	}
	if p, on := d.eng.Paused(); on {
		s.Paused = &PauseStatus{}
		if !p.Until.IsZero() {
			u := p.Until
			s.Paused.Until = &u
		}
	}
	if p, why := d.cfg.ProfileAt(at); p != nil {
		s.Profile = &ProfileStatus{ID: p.ID, Name: p.Name, Why: why}
	}
	for _, t := range d.cfg.Tunnels {
		ts := TunnelStatus{ID: t.ID, Name: t.Name, Type: t.Type, Error: d.errs[t.ID]}
		if tun, ok := d.tunnels[t.ID]; ok {
			ts.Running = true
			// A tunnel that runs but is not connected says why
			// (snakey: the server has not allowed this device yet).
			if p, ok := tun.(interface{ Problem() string }); ok {
				ts.Error = p.Problem()
			}
			if p, ok := tun.(interface{ Protocol() string }); ok {
				ts.Protocol = p.Protocol()
			}
			var seen time.Time
			ts.Rx, ts.Tx, seen = tun.counters()
			if !seen.IsZero() {
				ts.LastHandshake = &seen
			}
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	s.Unsupported = decide.New(d.cfg, nil).Unsupported
	return s
}

// Records returns the newest decided connections.
func (d *Daemon) Records() []engine.Record { return d.eng.Records() }

// Test says where a connection would go, without making one.
func (d *Daemon) Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error) {
	if name == "" && !dst.IsValid() && !app.Known() {
		return decide.Verdict{}, fmt.Errorf("give a name, an address or an app")
	}
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()
	return testFlow(cfg, app, name, dst), nil
}

func testFlow(cfg *config.Config, app config.App, name string, dst netip.Addr) decide.Verdict {
	f := decide.Flow{App: app, Dst: dst}
	if name != "" {
		f.Names = []string{name}
	}
	return decide.New(cfg, nil).Decide(f)
}

// running is a tunnel the daemon started.
type running interface {
	engine.Tunnel
	Close()
	// refresh makes the tunnel usable again at once after the machine
	// slept or changed network.
	refresh()
	// counters: bytes received and sent, and when the server was last
	// heard from (WireGuard: last handshake; OpenVPN: connected since).
	counters() (rx, tx uint64, seen time.Time)
}

type wgTunnel struct{ *wg.Tunnel }

func (t wgTunnel) counters() (uint64, uint64, time.Time) {
	st, err := t.Stats()
	if err != nil {
		return 0, 0, time.Time{}
	}
	return st.Rx, st.Tx, st.LastHandshake
}

func (t wgTunnel) refresh() { t.Refresh() }

type ovpnTunnel struct{ *ovpn.Tunnel }

func (t ovpnTunnel) refresh() { t.Reconnect() }

func (t ovpnTunnel) counters() (uint64, uint64, time.Time) {
	st := t.Stats()
	return st.Rx, st.Tx, st.Connected
}

func (d *Daemon) openWireGuard(t config.Tunnel, logf func(string, ...any)) (running, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o := wg.Options{Mark: d.sys.Mark(), Logf: logf, Resolve: d.lookup}
	if sp, ok := d.sys.(platform.SocketProtector); ok {
		o.Bind = wg.ProtectedBind(sp.ProtectSocket)
	}
	tun, err := wg.Open(ctx, t.Conf, o)
	if err != nil {
		return nil, err
	}
	var perr error
	for _, ep := range tun.Endpoints() {
		// A server on this machine is reached without leaving it.
		if ep.IsLoopback() {
			continue
		}
		perr = errors.Join(perr, d.sys.Protect(ep))
	}
	if perr != nil {
		tun.Close()
		return nil, perr
	}
	return wgTunnel{tun}, nil
}

func (d *Daemon) openOpenVPN(t config.Tunnel, logf func(string, ...any)) (running, error) {
	if !ovpn.Available {
		return nil, errors.New("this build of the helper has no OpenVPN support")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Server names are looked up here, outside the capture (resolve.go).
	profile := resolveRemotes(ctx, t.Conf, d.lookup)
	tun, err := ovpn.Open(ctx, profile, ovpn.Options{
		Username: t.Username, Password: t.Password, Logf: logf,
		// Called for the tunnel's own socket before it connects: keep
		// it out of the capture, as for a WireGuard endpoint.
		Protect: func(fd int, remote netip.Addr) error {
			if m := d.sys.Mark(); m != 0 {
				if err := markSocket(fd, m); err != nil {
					return err
				}
			}
			if sp, ok := d.sys.(platform.SocketProtector); ok {
				if err := sp.ProtectSocket(fd); err != nil {
					return err
				}
			}
			if !remote.IsValid() || remote.IsLoopback() {
				return nil
			}
			return d.sys.Protect(remote)
		},
	})
	if err != nil {
		return nil, err
	}
	return ovpnTunnel{tun}, nil
}

// controlSocket keeps one of a tunnel library's own sockets out of the
// capture: the mark on Linux, a per-socket protect on phones.
func (d *Daemon) controlSocket(_, _ string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		if m := d.sys.Mark(); m != 0 {
			if err = markSocket(int(fd), m); err != nil {
				return
			}
		}
		if sp, ok := d.sys.(platform.SocketProtector); ok {
			err = sp.ProtectSocket(int(fd))
		}
	}); cerr != nil {
		return cerr
	}
	return err
}

type snakeyTunnel struct{ *snakey.Tunnel }

func (t snakeyTunnel) refresh() { t.Reconnect() }

func (t snakeyTunnel) counters() (uint64, uint64, time.Time) {
	st := t.Stats()
	return st.Rx, st.Tx, st.Connected
}

// snakeyWorks: the snakey library's own sockets can be kept out of the
// capture on every system: a route per server address (macOS, Protect),
// a mark (Linux) or a call per socket (phones), the last two through the
// library's Control hook.
func (d *Daemon) snakeyWorks() bool { return true }

func (d *Daemon) openSnakey(t config.Tunnel, logf func(string, ...any)) (running, error) {
	// Both transports are tried, 5 s each, before the dial gives up.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tun, err := snakey.Open(ctx, t.Conf, d.snakeyOptions(logf, false))
	if err != nil {
		return nil, err
	}
	return snakeyTunnel{tun}, nil
}

// snakeyOptions are the options of the snakey sessions this device
// opens: their own sockets stay out of the capture. once: for a pass,
// good for one session.
func (d *Daemon) snakeyOptions(logf func(string, ...any), once bool) snakey.Options {
	return snakey.Options{
		Logf:    logf,
		Resolve: d.lookup,
		Protect: func(a netip.Addr) error {
			if !a.IsValid() || a.IsLoopback() {
				return nil
			}
			// The router this network goes out through (a tunnel that
			// ends at it, at home: SetLocal) is reached on the link;
			// a host route to the gateway through itself would cut it off.
			if a.Unmap() == d.sys.Gateway().Unmap() {
				return nil
			}
			return d.sys.Protect(a)
		},
		Control: d.controlSocket,
		Once:    once,
	}
}

// Woke is called when the machine has been asleep: every tunnel gets a
// new session right away. The virtual interface and the routes stay as
// they are the whole time, so traffic keeps coming to the helper; the
// policies decide what happens to it until the tunnel is back (an
// OpenVPN tunnel holds new connections for up to ovpn.Hold while it
// reconnects; after that the kill switch setting applies).
func (d *Daemon) Woke(slept time.Duration) {
	// The Mac may have woken up on another network: move the routes
	// first, so the tunnels' new sessions leave the right way.
	if _, err := d.refreshNetwork(); err != nil {
		d.logf("network: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logf("awake after %v asleep: refreshing %d tunnel(s)", slept.Round(time.Second), len(d.tunnels))
	// The router's home address may not be on this network.
	d.setLocalLocked(nil, nil)
	for _, t := range d.tunnels {
		t.refresh()
	}
	// The machine may have woken up on another network.
	d.eng.SetHome("", nil)
	d.eng.SetAwayDirect(nil)
	d.kickHome() // direct paths get the new network's router there
}

// networkWatcher is a platform that can follow changes of the real
// network (macOS: platform.darwin.Refresh).
type networkWatcher interface {
	Refresh() (changed bool, err error)
}

func (d *Daemon) refreshNetwork() (bool, error) {
	w, ok := d.sys.(networkWatcher)
	if !ok {
		return false, nil
	}
	return w.Refresh()
}

// WatchNetwork looks at the real network every interval. When the
// device moved to another network, the routes were moved by the
// platform; the tunnels then get new sessions at once, as after sleep,
// instead of waiting for their old ones to time out.
func (d *Daemon) WatchNetwork(ctx context.Context, every time.Duration) {
	if _, ok := d.sys.(networkWatcher); !ok {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		changed, err := d.refreshNetwork()
		if err != nil {
			// Logged once per outage, not every interval.
			if !failing {
				d.logf("network: %v", err)
			}
			failing = true
		} else {
			failing = false
		}
		if !changed {
			continue
		}
		d.NetworkChanged()
	}
}

// NetworkChanged is called when the device moved to another real
// network (by WatchNetwork, or by the app where the operating system
// tells the app): the tunnels get new sessions at once, and connected
// mode looks whether this network is home.
func (d *Daemon) NetworkChanged() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logf("network changed: refreshing %d tunnel(s)", len(d.tunnels))
	// The router's home address may not be on this network.
	d.setLocalLocked(nil, nil)
	for _, t := range d.tunnels {
		t.refresh()
	}
	// Another network: it may be home, or no longer home.
	d.eng.SetHome("", nil)
	d.eng.SetAwayDirect(nil)
	d.kickHome()
}
