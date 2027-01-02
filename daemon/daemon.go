// Package daemon is the background helper: it owns the virtual
// interface, runs the tunnels and the engine, and serves the local API
// the apps' user interfaces talk to.
package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/gateway"
	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/extension/reach"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/wg"
)

// Daemon is a running core.
type Daemon struct {
	copied copied // copy.go
	path   string
	sys    platform.System
	eng    *engine.Engine
	mitm   *mitm.Proxy // mitm.go
	cap    *capture.Stack
	srv    *server.Server   // the snakey server for other devices (server.go)
	gw     *gateway.Gateway // gateway mode (server.go)
	// fwd shares the system's forwarding (nil: none) among gateway
	// mode and the VPN servers' tunnel interfaces.
	fwd *platform.ForwardHub
	// ovpn is the OpenVPN server (server.go).
	ovpn *ovpnsrv.Server
	// wgs is the WireGuard server (server.go).
	wgs *server.WireGuard
	// srvConf is the server's configuration (its own file); srvMu is
	// held while it is changed.
	srvMu   sync.Mutex
	srvConf *config.Server
	// clientNets: see isClient.
	clientNets atomic.Pointer[[]netip.Prefix]
	// srvID and srvRev name srvConf as it is now (ServerView.Revision).
	srvID  string
	srvRev int
	// ctl lets controllers in (control.go). Its settings change before
	// srvMu is taken.
	ctl *control.Manager
	// sync is the place where other devices leave what they share, off by
	// default.
	sync *synchome.Home
	// devices keeps this device's policies the same as those of others, for
	// longer than this Daemon (nil: nothing does).
	devices atomic.Pointer[DeviceSync]
	// browser is what the browser extension added (browser.go).
	browser browserAdds
	// pages is what it told of the pages (browserpages.go).
	pages browserPages
	// waits is the server waiting for a device to pair.
	waits snakeypair.Waits
	// pairListen is where to wait for devices (tests; "": pair.Port
	// on every address, announced over mDNS).
	pairListen string
	// srvLoadErr: the server's file could not be read; it is kept as
	// it is (its keys are the devices' trust) until that is fixed.
	srvLoadErr string
	// awake keeps the computer awake while it serves; servingSt is what
	// that and the firewall rules came to (serving.go).
	awake         awaker
	servingSt     ServingStatus
	rules         []inbound.Rule // the firewall rules last set
	rulesSet      bool
	servingClosed bool
	awakeTimer    *time.Timer // the next try for a lost or refused lock
	awakeTries    int
	log           *Log
	logf          func(string, ...any) // log.Logf

	// applying is held for a whole apply, so two never interleave;
	// mu is only held for short reads and swaps, so status calls do not
	// wait while tunnels connect.
	applying sync.Mutex
	// cfgMu orders the writes of the configuration file; it is held
	// briefly, never while tunnels open. next (mu) is the configuration
	// saved last while it waits to be applied: a change starts from it,
	// not from cfg.
	cfgMu sync.Mutex
	next  *config.Config

	mu      sync.Mutex
	cfg     *config.Config
	tunnels map[string]running
	// invites are the snakey tunnels' configurations taken from their
	// servers' new invites (tunnel id -> the conf it replaces and the
	// new one); see takeInvite.
	invites map[string]takenInvite
	// cfgID and cfgRev name the configuration as it is now (ConfigAt).
	cfgID   string
	cfgRev  int
	errs    map[string]string // tunnel id -> why it is not running
	home    HomeStatus
	closed  bool // Close ran: no tunnel may be added after it
	offline bool // no network: tunnels do not try to connect (setOffline)
	// waiting are the tunnels expected to be usable soon, until when
	// (zero: until further notice); see engine.SetWaiting. While one
	// waits, its policies never go out directly.
	waiting map[string]time.Time
	// health is what the checks of the tunnels found, by id (health.go).
	health map[string]healthOf
	// checks are those on their way.
	checks map[string]*healthCheck
	// picks are the tunnels the policies that go by speed try first
	// (fastest.go).
	picks map[int]pick
	// away: the direct paths used away from home, by policy (direct.go).
	away map[int]awayPath
	// Metered says whether data costs on the network the device is on, so
	// that no speed is measured there (speed.go); nil: it never does. Set
	// it before WatchHealth runs.
	Metered func() bool
	// speedTried is when a tunnel's speed was last measured, or tried to
	// be; speedStop ends the tests on their way (nil: there are none).
	speedTried map[string]time.Time
	speedStop  context.CancelFunc

	// asn are the address lists for asn: rules (asn.go).
	asn asnLists

	ext *keep.Keeper // extensions.go

	// sessions keeps what rules with ttl=-1 decided (sessions.go).
	sessions *sessionsFile

	// turns are policies that a change of the network turns on or off, by the profile,
	// and turning says that it is being done. placed is what lastPlace has.
	turns   map[int][]decide.Turn
	turning bool
	placed  string

	homeKick chan struct{}
	// refusalLook is when a router that refused a connection was last
	// looked at for it (lookAfterRefusal).
	refusalLook atomic.Int64
	// healthKick has WatchHealth look at once (kickHealth).
	healthKick chan struct{}
	// seen is the router the last look at the network found (nil: none
	// answered); seenGen changes when the network does.
	seen    *seenRouter
	seenGen int
	direct  directs // direct paths to router policies' far servers (direct.go)
	follow  follows // routers whose policies this device follows (follow.go)

	resolverTurn atomic.Uint32 // which of the host's resolvers is asked next
	// reopenQueued: a reopenMissing waits for applying; another ask
	// meanwhile is covered by it (see queueReopen).
	reopenQueued atomic.Bool

	// life ends when Close begins, and with it the tries to open a tunnel.
	life lifetime
	// protMu: no Protect runs once sys closes (see protect).
	protMu sync.RWMutex
}

// Start loads the configuration at path and starts routing through sys.
// It returns as soon as the capture runs: the tunnels connect in the
// background (Status says "starting" until each one is up), so a slow or
// unreachable server does not hold up the helper and its API.
func Start(path string, sys platform.System, logf func(string, ...any)) (*Daemon, error) {
	return StartLog(path, sys, NewLog(logf))
}

// StartLog is Start with the log to report to, which may outlive the
// daemon.
func StartLog(path string, sys platform.System, log *Log) (*Daemon, error) {
	logf := log.Logf
	cfg, err := load(path, (&asnLists{dir: asnDir(path)}).prefixes, logf)
	if err != nil {
		return nil, err
	}
	d := &Daemon{path: path, sys: sys, log: log, logf: logf, eng: engine.New(sys), tunnels: map[string]running{}, errs: map[string]string{},
		home: HomeStatus{State: HomeOff, Policies: []router.Policy{}}, homeKick: make(chan struct{}, 1), healthKick: make(chan struct{}, 1), cfgID: rand.Text(),
		asn: asnLists{dir: asnDir(path), kick: make(chan struct{}, 1)}}
	clearBodies(path)
	d.mitm = newMITM(path)
	d.eng.SetMITM(d.mitm)
	d.ext = newExtensions(path, logf)
	d.ext.Changed = d.eng.ForgetExtensions
	d.eng.SetExtensions(d.ext.Host.Connection)
	d.eng.SetFunctions(d.ext.Host.Call)
	d.mitm.Extensions = d.ext.Host
	d.mitm.Call, d.mitm.Started = d.told, d.started
	d.sessions = keepSessions(path, d.eng.Sessions(), logf)
	d.readPlace()
	if rs, ok := sys.(platform.ResolverSource); ok {
		d.eng.SetResolvers([]netip.Addr{platform.DNS4, platform.DNS6}, rs.Resolvers)
	}
	if w, ok := sys.(platform.NetworkWatcher); ok && w.Offline() {
		d.offline = true
		logf("no network yet: tunnels wait for one")
	}
	d.newServer()
	d.newControl()
	d.newSyncHome()
	d.applying.Lock()
	ids := d.swapConfig(cfg)
	if d.cap, err = capture.New(sys.Device(), d.eng, capture.Options{}); err != nil {
		d.applying.Unlock()
		d.mu.Lock()
		d.closed = true
		d.mu.Unlock()
		return nil, err
	}
	if ps, ok := sys.(platform.PacketSource); ok {
		ps.SetPackets(d.cap.Inject)
	}
	// Not before: until swapConfig there were no policies to go by.
	d.ext.Host.Carry(reach.New(d.eng.Errand, nil))
	started := false
	defer func() {
		if !started { // a panic, which the caller may recover from
			d.Close()
		}
	}()
	d.ctl.Start()
	d.sync.Start()
	d.startServer()
	started = true
	go func() {
		defer d.applying.Unlock()
		d.openTunnels(cfg, ids)
	}()
	return d, nil
}

// Done is closed when the capture stopped.
func (d *Daemon) Done() <-chan struct{} { return d.cap.Done() }

// Close stops everything and removes the routes.
func (d *Daemon) Close() {
	d.life.end()
	d.protMu.Lock() // those that run have ended, and none begins
	d.protMu.Unlock()
	d.cfgMu.Lock() // the same for what writes the files
	d.cfgMu.Unlock()
	d.stopDirects()
	d.waits.Close(ErrClosed)
	if d.ctl != nil {
		d.ctl.Close()
	}
	if d.sync != nil {
		d.sync.Close()
	}
	if d.srv != nil {
		d.srv.Close()
	}
	if d.wgs != nil {
		d.wgs.Close()
	}
	if d.ovpn != nil {
		d.ovpn.Close()
	}
	if d.gw != nil {
		d.gw.Close()
	}
	d.stopServing()
	d.sys.Close()
	d.cap.Close()
	d.ext.Close()
	d.mitm.Hub.Stop()
	d.mitm.Hub.Flush(2 * time.Second)
	clearBodies(d.path)
	if d.sessions != nil {
		d.sessions.close()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.closeTunnels()
}

// lifetime is a context that end ends.
type lifetime struct {
	once   sync.Once
	c      context.Context
	cancel context.CancelFunc
}

func (l *lifetime) ctx() context.Context {
	l.once.Do(func() { l.c, l.cancel = context.WithCancel(context.Background()) })
	return l.c
}

func (l *lifetime) end() {
	l.ctx()
	l.cancel()
}

// protect is sys.Protect until Close begins: a route that it adds to a
// closed system would stay for good.
func (d *Daemon) protect(a netip.Addr) error {
	d.protMu.RLock()
	defer d.protMu.RUnlock()
	if d.life.ctx().Err() != nil {
		return ErrClosed
	}
	return d.sys.Protect(a)
}

func (d *Daemon) closeTunnels() {
	for id, t := range d.tunnels {
		t.Close()
		delete(d.tunnels, id)
	}
}

// Config returns the current configuration, with the snakey
// configurations its tunnels took from their servers' new invites.
func (d *Daemon) Config() *config.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.latestLocked()
}

// configRevision names the configuration as it is now. d.mu is held.
func (d *Daemon) configRevision() string { return fmt.Sprintf("%s-%d", d.cfgID, d.cfgRev) }

// ConfigAt is Config and its revision.
func (d *Daemon) ConfigAt() (*config.Config, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.latestLocked(), d.configRevision()
}

var errConfigChanged = errors.New("the settings changed meanwhile: read them again and redo the change")

// SetConfigAt is SetConfig for a configuration made from the given
// revision, refused with errConfigChanged if that is no longer the
// current one. It returns the revision this made.
func (d *Daemon) SetConfigAt(cfg *config.Config, revision string) (string, error) {
	return d.changeConfig(func() (*config.Config, error) {
		d.mu.Lock()
		now := d.configRevision()
		d.mu.Unlock()
		if revision != now {
			return nil, errConfigChanged
		}
		d.follow.current = true
		return cfg, nil
	})
}

// takenInvite is a snakey tunnel's configuration brought up to its
// server's new invite (another address, port, protocol or key): to
// replaces from, the conf text the configuration holds.
type takenInvite struct{ from, to string }

// withInvitesLocked returns cfg with the taken invites in place: cfg
// itself when there are none to put in, else a copy. d.mu is held.
func (d *Daemon) withInvitesLocked(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	var out *config.Config
	for i, t := range cfg.Tunnels {
		inv, ok := d.invites[t.ID]
		if !ok || t.Conf != inv.from {
			continue
		}
		if out == nil {
			c := *cfg
			c.Tunnels = slices.Clone(cfg.Tunnels)
			out = &c
		}
		out.Tunnels[i].Conf = inv.to
	}
	if out == nil {
		return cfg
	}
	return out
}

// takeInvite keeps a snakey tunnel's configuration that took its server's
// new invite (snakey.Options.OnInvite): the saved configuration gets it
// and Config shows it, so the apps keep it. The running tunnel uses it
// already, so nothing restarts. from is the conf the tunnel was opened
// with; a configuration that changed it since wins.
func (d *Daemon) takeInvite(id, from, to string) {
	var err error
	defer caught(d.logf, "tunnel "+id+": its server's new invite", &err) // a goroutine of the tunnel's
	d.cfgMu.Lock()
	defer d.cfgMu.Unlock()
	cfg := d.withInvite(id, from, to)
	if cfg == nil {
		return
	}
	d.logf("tunnel %s: took the server's new invite (address, port, protocol or key changed)", id)
	if err := cfg.Save(d.path); err != nil {
		d.logf("tunnel %s: could not save the server's new invite: %v", id, err)
	}
}

// withInvite notes the new invite and returns the configuration with it (nil:
// the tunnel is no longer the one it is for). d.cfgMu is held.
func (d *Daemon) withInvite(id, from, to string) *config.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.cfg.Tunnel(id)
	if !ok || t.Conf != from || d.closed {
		return nil
	}
	if d.invites == nil {
		d.invites = map[string]takenInvite{}
	}
	d.invites[id] = takenInvite{from: from, to: to}
	d.cfgRev++
	d.devices.Load().Changed()
	return d.latestLocked()
}

// snakeyConf is the conf a snakey tunnel opens with: the configuration's,
// or what it became from the server's new invite.
func (d *Daemon) snakeyConf(t config.Tunnel) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if inv, ok := d.invites[t.ID]; ok && inv.from == t.Conf {
		return inv.to
	}
	return t.Conf
}

// SetConfig validates, saves and applies a configuration.
func (d *Daemon) SetConfig(cfg *config.Config) error {
	_, err := d.changeConfig(func() (*config.Config, error) { return cfg, nil })
	return err
}

// latestLocked is the configuration saved last, with the taken invites;
// it may not be applied yet. d.mu is held.
func (d *Daemon) latestLocked() *config.Config {
	if d.next != nil {
		return d.withInvitesLocked(d.next)
	}
	return d.withInvitesLocked(d.cfg)
}

// changeConfig saves the configuration make returns and applies it. make
// may start from latestLocked: no other change comes in between. nil:
// nothing to change. It returns the revision this made ("": none).
func (d *Daemon) changeConfig(make func() (*config.Config, error)) (string, error) {
	cfg, rev, err := func() (cfg *config.Config, rev string, err error) {
		d.cfgMu.Lock()
		defer d.cfgMu.Unlock() // also when a rule makes Validate panic (mobile.Core.Call goes on)
		if cfg, err = make(); err == nil && cfg != nil {
			rev, err = d.saveConfig(cfg)
		}
		return cfg, rev, err
	}()
	if err != nil || cfg == nil {
		return "", err
	}
	d.applyNext()
	return rev, nil
}

// saveConfig validates and saves cfg, to be applied next, and returns
// its revision. d.cfgMu is held.
func (d *Daemon) saveConfig(cfg *config.Config) (string, error) {
	// An app that still had a snakey conf from before its server's new
	// invite sends the newer one: the old one no longer reaches the
	// server.
	d.mu.Lock()
	for i, t := range cfg.Tunnels {
		if inv, ok := d.invites[t.ID]; ok && t.Conf == inv.from {
			cfg.Tunnels[i].Conf = inv.to
		}
	}
	d.mu.Unlock()
	sent := cfg
	cfg, follows, err := d.saveFollowed(cfg)
	if err != nil {
		return "", err
	}
	defer d.ext.Follow(d.codes) // before an apply that may wait; after the unlock
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, inv := range d.invites {
		if t, ok := cfg.Tunnel(id); !ok || t.Conf != inv.to {
			delete(d.invites, id)
		}
	}
	d.next = cfg
	d.savedLocked(follows)
	d.cfgRev++
	d.devices.Load().Changed()
	rev := d.configRevision()
	if cfg != sent {
		// Not as the app sent it: it has to read it again.
		d.cfgRev++
	}
	return rev, nil
}

// applyNext restarts the tunnels the configuration uses and swaps the
// policies in. A tunnel that cannot start is reported in Status; its
// policies then fall back or block as their kill switch says.
//
// The old tunnels are closed first (a WireGuard key or an OpenVPN login
// used twice at once confuses the server), the new policies apply at
// once with no tunnel usable, and the tunnels are opened side by side
// without holding d.mu, so Status, Config and Records answer while they
// connect. Each tunnel is put to use as soon as it is up: a slow one
// does not hold up the others.
//
// It applies what was saved last; when an apply that came after that has
// done so already, there is nothing left to do.
func (d *Daemon) applyNext() {
	d.applying.Lock()
	defer d.applying.Unlock()
	d.mu.Lock()
	cfg := d.next
	d.mu.Unlock()
	if cfg == nil {
		return
	}
	d.openTunnels(cfg, d.swapConfig(cfg))
}

// decideLocked compiles cfg, with rules someone typed. d.mu is held, and
// given back if that panics: phones go on after it (mobile.Core.Call).
func (d *Daemon) decideLocked(cfg *config.Config) (dec *decide.Engine) {
	defer func() {
		if dec == nil {
			d.mu.Unlock()
		}
	}()
	return compile(cfg, d.asn.prefixes)
}

// swapConfig makes cfg the configuration with none of its tunnels up
// yet, closes the old tunnels and returns the ids of those to open.
// d.applying is held.
func (d *Daemon) swapConfig(cfg *config.Config) []string {
	// The device's own tunnels run in connected mode too: they carry
	// the traffic whenever the device is not at home.
	ids := used(cfg)
	d.setMITM(cfg)
	if d.ext != nil && d.Config() == nil { // the start
		d.ext.Set(cfg.Extensions)
	}
	d.mu.Lock()
	dec := d.decideLocked(cfg) // first: when it panics the old one goes on
	old := d.tunnels
	d.tunnels = map[string]running{}
	d.errs = map[string]string{}
	d.waiting = map[string]time.Time{}
	for _, id := range ids {
		d.errs[id] = "starting"
		d.waitLocked()[id] = time.Time{}
	}
	d.cfg = cfg
	if d.next == cfg {
		d.next = nil
	}
	d.eng.SetWaiting(maps.Clone(d.waiting))
	d.eng.Set(dec, map[string]engine.Tunnel{})
	d.asn.look() // the rules may name other networks
	// The network did not change with the configuration: at the home
	// router the device stays at home, with the new policies. (Counting
	// as away until the next look refused, or sent another way, every
	// connection handed to the router after each save.) The look that
	// follows asks the router again.
	d.applyHomeLocked(cfg)
	d.turnedLocked(cfg)
	d.kickHome()
	d.sendHealthLocked() // by the new policies
	d.mu.Unlock()
	d.ext.Apply(cfg.Extensions, d.codes)
	for id, t := range old {
		d.closeOld(id, t) // logged: the others still close, and the new ones open
	}
	decide.Prune(d.eng.Sessions(), cfg) // compiles rules too, also of policies that are off: not under d.mu
	return ids
}

// errOffline is the status of a tunnel that waits for a network.
var errOffline = errors.New(snakey.OfflineProblem)

// openTunnels opens the tunnels ids of cfg side by side and puts each to
// use as soon as it is up. With no network they are not tried: they
// wait (errOffline) until the network is back (reopenMissing).
// d.applying is held.
func (d *Daemon) openTunnels(cfg *config.Config, ids []string) {
	d.mu.Lock()
	offline := d.offline
	d.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		t, _ := cfg.Tunnel(id)
		switch {
		case !t.Enabled:
			d.publish(cfg, id, nil, errors.New("switched off"))
			continue
		case offline:
			d.publish(cfg, id, nil, errOffline)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			began := time.Now()
			tun, err := d.openAfter(nil, t)
			if err != nil {
				d.logf("tunnel %s: %v", id, err)
			} else {
				d.logf("tunnel %s: ready after %v", id, time.Since(began).Round(time.Millisecond))
			}
			d.publish(cfg, id, tun, err)
		}()
	}
	wg.Wait()
}

// publish puts one opened tunnel to use (or records why it did not
// open), unless the configuration changed or the helper closed meanwhile.
// It returns why the tunnel is not in use, if it failed or the helper
// closed.
func (d *Daemon) publish(cfg *config.Config, id string, tun running, err error) error {
	d.mu.Lock()
	closing := d.closed || d.life.ctx().Err() != nil
	if closing || d.cfg != cfg {
		if closing {
			err = ErrClosed
		}
		d.mu.Unlock()
		if tun != nil {
			tun.Close()
		}
		return err
	}
	t, _ := cfg.Tunnel(id)
	if err != nil && d.offline && t.Enabled {
		// It could not open for want of a network, or will be tried again
		// with the others when there is one (reopenMissing).
		err = errOffline
	}
	switch {
	case errors.Is(err, errOffline):
		d.errs[id] = err.Error()
		d.waitLocked()[id] = time.Time{}
	case err != nil && t.Enabled && d.reopenQueued.Load():
		// The network just came back or changed, and this try may have been
		// for the one before: reopenMissing is next, once applying is free.
		d.errs[id] = "starting"
		d.waitLocked()[id] = time.Time{}
	case err != nil:
		// Failed: the policies' kill switch settings decide now.
		d.errs[id] = err.Error()
		delete(d.waiting, id)
	default:
		delete(d.errs, id)
		d.tunnels[id] = tun
		if d.offline {
			// The network went away while it connected.
			tun.setOffline(true)
			d.waitLocked()[id] = time.Time{}
		} else {
			d.waitLocked()[id] = time.Now().Add(Settle)
		}
	}
	d.eng.SetWaiting(maps.Clone(d.waiting))
	d.eng.SetTunnels(d.liveLocked())
	// Connected mode looks again: a snakey tunnel that ends at the
	// router of this network learns the router's address there.
	d.kickHome()
	d.kickHealth()
	d.mu.Unlock()
	return err
}

// queueReopen runs reopenMissing in the background. Asks that come
// while one still waits for its turn are covered by that one (it looks
// at the state once it runs), so a burst of network changes does not
// queue one open after another of an unreachable server, each holding
// applying (and so a settings save) for its whole timeout.
func (d *Daemon) queueReopen() {
	if !d.reopenQueued.CompareAndSwap(false, true) {
		return
	}
	go d.reopenMissing()
}

// reopenMissing opens the tunnels the configuration uses that are not
// running (they failed, or waited for a network), after the network came
// back or changed. Switched-off ones stay off.
func (d *Daemon) reopenMissing() {
	d.applying.Lock()
	defer d.applying.Unlock()
	// From here on, a new ask needs a new look: the state may change
	// while this one opens.
	d.reopenQueued.Store(false)
	d.mu.Lock()
	if d.closed || d.offline {
		d.mu.Unlock()
		return
	}
	cfg := d.cfg
	var ids []string
	for _, id := range used(cfg) {
		if _, up := d.tunnels[id]; up {
			continue
		}
		if t, _ := cfg.Tunnel(id); !t.Enabled {
			continue
		}
		ids = append(ids, id)
		d.errs[id] = "starting"
		d.waitLocked()[id] = time.Time{}
	}
	d.eng.SetWaiting(maps.Clone(d.waiting))
	d.mu.Unlock()
	if len(ids) > 0 {
		d.logf("starting %d tunnel(s) that were not running", len(ids))
		d.openTunnels(cfg, ids)
	}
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
	d.waitLocked()[id] = time.Time{}
	d.eng.SetWaiting(maps.Clone(d.waiting))
	d.eng.SetTunnels(d.liveLocked())
	d.kickHome()
	d.mu.Unlock()
	d.logf("tunnel %s: restarting", id)
	tun, err := d.openAfter(old, t)
	if err != nil {
		d.logf("tunnel %s: %v", id, err)
	}
	return d.publish(cfg, id, tun, err)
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
		if !cfg.MayRun(p) {
			continue
		}
		for _, p := range cfg.Ways(p) {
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
	// Health is what the checks found (health.go); absent before the
	// first one.
	Health *TunnelHealth `json:"health,omitempty"`
}

// features are Status.Features: "country" is a policy's expected_country,
// "selection" its choice of the fastest tunnel and "selection_speed" by
// download speed (config.SelectSpeed, SelectBalanced), "dns_protocol" encrypted
// lookups (config.Leak.DNSProtocol), "dns_lists" config.Config.DNSLists and
// GET /v1/dns/lists, "sniff_sni" config.Config.SniffSNI,
// "drop_mode" config.Policy.DropMode, "webrtc" config.Leak.WebRTC,
// "own_dns": a policy's own choice about encrypted DNS wins over the
// device-wide one (config.Leak OwnDoT, OwnDoH, DoHCanary), "mitm"
// config.Config.MITM and the calls under /v1/mitm, "all_private": a policy
// that takes all traffic takes private addresses too and uses none of its
// rules (config.Policy.AllTraffic), "missing" config.Missing and the uid of
// policies and profiles, "follow_router" the calls under /v1/follow and
// Status.Follows, "follow_own" /v1/follow/own and /back, "path" GET /v1/path and config.Tunnel.FastHop, "problems"
// PolicyWay.Problem, "mitm_rules" the mode
// "intercept" of POST /v1/rules/check, "mitm_activity" engine.Record.Conn and
// quiet=1 of /v1/mitm/live, "mitm_requests" requests are there without
// {"content":true} too, and config.MITM.OnlyWatched, "policy_mitm" config.Policy.MITM,
// "mitm_accept" config.MITM.AcceptIncoming,
// "mitm_lists" config.Config.MITMLists and the calls under /v1/mitm/lists,
// "policy_content" config.Policy.Content, "mitm_auto" config.Policy.MITMAuto
// and POST /v1/mitm/needs,
// "keep_bodies" config.MITM.KeepBodies and /v1/mitm/live/{id}/body,
// "mitm_ech" config.MITM.ECHAsSent,
// "open_ech" config.MITM.OpenECH, "fake" the fake: lines and
// POST /v1/mitm/fake, "mitm_edit" the lines of sitelist/edit.go,
// "mitm_where" param=, reqheader= and respheader= there,
// "mitm_rewrite" rewrite:, "mitm_rewrite_site" to another site,
// "named_stars" "*" alone on a line of config.Policy.MITM is the sites that
// the policy's rules name, and "**" every site,
// "site_groups" (a.com|b.com) in rules, * and ** in front of the end of a path
// and ** behind a command there,
// "mitm_messages" part=message and GET /v1/mitm/live/{id}/messages/{n},
// "mitm_again" the calls of again.go, "mitm_answers" those of them for
// answers that wait,
// "extensions" config.Config.Extensions, the rules and the lines of
// interception that name them, and the calls under /v1/extensions,
// "extensions_cloud" POST /v1/extensions/cloud, "extensions_test" the call
// of that name, "extensions_watch" "watch" in .../allow,
// "extensions_timer" the line @timer, "extensions_websocket" part=message in
// extension:, "mitm_try" the calls of try.go,
// "exits" config.Config.Exits and UseExits,
// "hiss" rules in version 2 in config.Policy.Domains and RuleList.Domains, and
// POST /v1/rules/format and /v1/rules/convert, "hiss_mitm" them in
// config.Policy.MITM, and "hiss_extensions" version 2.1 of them, with one text for both
// and the line use ... from extension: the apps offer that version then,
// "hiss_22" version 2.2, where the text names the policy's apps and rule lists too, with
// POST /v1/rules/newest and /v1/rules/blocks,
// "colours" POST /v1/colours,
// "browser" POST /v1/browser, "browser_pages" its reports and
// GET /v1/browser/pages,
// "only_here" config.Policy.OnlyHere, RulesHere and the marks of the same name,
// and "changes" in "parsed" of /v1/mitm/live/{id}.
var features = []string{"country", "selection", "selection_speed", "dns_protocol", "own_dns", "dns_lists", "sniff_sni", "drop_mode", "webrtc", "mitm", "all_private", "missing", "follow_router", "follow_own", "path", "problems", "mitm_rules", "mitm_activity", "mitm_requests", "policy_mitm", "mitm_ech", "open_ech", "fake", "mitm_edit", "mitm_where", "mitm_rewrite", "mitm_rewrite_site", "site_groups", "named_stars", "keep_bodies", "mitm_messages", "mitm_again", "mitm_answers", "extensions", "policy_content", "mitm_lists", "mitm_try", "extensions_cloud", "mitm_auto", "exits", "browser", "browser_pages", "only_here", "mitm_accept", "extensions_test", "extensions_watch", "extensions_timer", "extensions_websocket", "hiss", "hiss_mitm", "hiss_extensions", "hiss_22", "colours"}

// Status is the daemon's state.
type Status struct {
	Version string `json:"version"`
	// Running: traffic is being routed. false where the app can have
	// the core stopped (phones, see Offline).
	Running bool `json:"running"`
	// Build is the SHA-256 of the helper's program file (see Build).
	Build string `json:"build,omitempty"`
	// System is the operating system, as Go names it. ServerPin is the key
	// of the snakey server here (also while it is off), which a tunnel to
	// it has as server_pin. By both, a device that manages this one shows
	// it as one device (control.Known).
	System    string `json:"system"`
	ServerPin string `json:"server_pin,omitempty"`
	Mode      string `json:"mode"`
	// ConfigRevision names the saved configuration: another one, and
	// GET /v1/config answers something else than before.
	ConfigRevision string `json:"config_revision,omitempty"`
	// Features are the settings this helper knows that older ones drop
	// without a word (features below), so the app can say so.
	Features  []string       `json:"features"`
	Interface string         `json:"interface"`
	Tunnels   []TunnelStatus `json:"tunnels"`
	Home      HomeStatus     `json:"home"`
	// RouterPolicies are the names of the policies each saved router
	// offers, by its key, as last seen on its network or through the
	// tunnel to it. An empty list: it offers none. A router that is
	// absent was not seen yet.
	RouterPolicies map[string][]string `json:"router_policies,omitempty"`
	// Follows are the routers whose policies this device takes over as a
	// profile, or asked to (follow.go). GET /v1/follow has the details.
	Follows []FollowView `json:"follows,omitempty"`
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
	// Offline: the device has no network; tunnels wait for one instead
	// of trying to connect.
	Offline bool `json:"offline,omitempty"`
	// Paused is the running pause (nil: not paused). Until is absent for
	// a pause that lasts until resumed.
	Paused *PauseStatus `json:"paused,omitempty"`
	// Extensions says which of the extensions may run here and do.
	Extensions []ExtensionStatus `json:"extensions,omitempty"`
	// Profile is the profile running now (nil: every policy runs).
	Profile *ProfileStatus `json:"profile,omitempty"`
	// Policies say how each policy's connections go right now, in the
	// configuration's order (way.go).
	Policies    []PolicyWay  `json:"policies,omitempty"`
	Stats       engine.Stats `json:"stats"`
	Unsupported []string     `json:"unsupported,omitempty"`
	// Server is the snakey server for other devices (nil: none set up).
	Server *server.Status `json:"server,omitempty"`
	// Gateway is gateway mode's state, when it is on.
	Gateway *gateway.Status `json:"gateway,omitempty"`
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
	d.mu.Lock()
	d.stopSpeedLocked()
	d.mu.Unlock()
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
	// The server's state first, without d.mu: its lock can be held
	// while it starts listening.
	srv, gws := d.serverStatus(), d.gatewayStatus()
	conf := d.pairServer()
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{Version: Version, Features: features, Running: true, Build: Build(), System: runtime.GOOS, ServerPin: serverPin(conf), Mode: d.cfg.Mode, Interface: d.sys.Name(), Stats: d.eng.Stats(), Tunnels: []TunnelStatus{}, OpenVPN: ovpn.Available, Snakey: d.snakeyWorks(), Home: d.home, Offline: d.offline, ConfigRevision: d.configRevision(), Follows: d.followViews(d.latestLocked())}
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
			if h := d.healthOfLocked(t.ID, tun); !h.Checked.IsZero() {
				ts.Health = &h
			}
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	s.RouterPolicies = d.offeredBy(d.cfg)
	s.Extensions = d.ext.Status()
	s.Server = srv
	s.Gateway = gws
	// Not compiled again: apps ask for the status every second or two, and
	// policies can have thousands of rules.
	dec := d.eng.Rules()
	s.Unsupported = slices.Concat(dec.Unsupported, d.asn.problems(dec.ASNs), notShared(dec.Shares, conf))
	s.Policies = d.policyWaysLocked(at, s.Paused != nil, s.Directs)
	return s
}

// Records returns the newest decided connections, each with the phrase
// for the way it went (Record.Way).
func (d *Daemon) Records() []engine.Record {
	recs := d.eng.Records()
	cfg := d.Config()
	for i := range recs {
		recs[i].Way = recordWay(cfg, recs[i])
	}
	return recs
}

// Test says where a connection would go, without making one: at the
// place the device is now.
func (d *Daemon) Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error) {
	return d.testAsking(app, name, dst, d.ext.Look())
}

// testAsking is Test, which asks ask about extensions; an empty one: all of
// them count as failed.
func (d *Daemon) testAsking(app config.App, name string, dst netip.Addr, ask engine.AskNow) (decide.Verdict, error) {
	if name == "" && !dst.IsValid() && !app.Known() {
		return decide.Verdict{}, fmt.Errorf("give a name, an address or an app")
	}
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()
	return d.testWith(decide.New(cfg, d.asn.prefixes), app, name, dst, ask), nil
}

func (d *Daemon) testWith(dec *decide.Engine, app config.App, name string, dst netip.Addr, ask engine.AskNow) decide.Verdict {
	return testFlow(dec, d.eng.At(), d.eng.Sessions(), app, name, dst, d.eng.Near(dst), d.eng.ReverseNames(dst), ask)
}

func testFlow(dec *decide.Engine, at string, s *decide.Sessions, app config.App, name string, dst netip.Addr, near bool, reverse []string, ask engine.AskNow) decide.Verdict {
	f := decide.Flow{At: at, App: app, Dst: dst, Sessions: s, Near: near}
	if name != "" {
		f.Names = []string{name}
	} else {
		f.Reverse = reverse
	}
	f.Extensions = engine.Answers(dec, f, ask)
	v := dec.Decide(f)
	if !near { // engine: weighLocked
		v = v.Likely(false)
	}
	// "The router decides" goes out as it is (ActionDirect), but it is
	// the router's rules that say where: not the same answer.
	if v.RouterDecides {
		v.Action = config.ActionRouter
	}
	return v
}

// running is a tunnel the daemon started.
type running interface {
	engine.Tunnel
	Close()
	// refresh makes the tunnel usable again at once after the machine
	// slept or changed network.
	refresh()
	// setOffline(true) stops the tunnel trying to connect while the
	// device has no network; setOffline(false) has it connect again.
	setOffline(bool)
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

func (t wgTunnel) setOffline(off bool) {
	if off {
		t.Pause()
	} else {
		t.Resume()
	}
}

type ovpnTunnel struct{ *ovpn.Tunnel }

func (t ovpnTunnel) refresh() { t.Reconnect() }

func (t ovpnTunnel) setOffline(off bool) {
	if off {
		t.Pause()
	} else {
		t.Resume()
	}
}

func (t ovpnTunnel) counters() (uint64, uint64, time.Time) {
	st := t.Stats()
	return st.Rx, st.Tx, st.Connected
}

func (d *Daemon) openWireGuard(t config.Tunnel, logf func(string, ...any)) (running, error) {
	ctx, cancel := context.WithTimeout(d.life.ctx(), 10*time.Second)
	defer cancel()
	o := wg.Options{Mark: d.sys.Mark(), Logf: logf, Resolve: d.lookup}
	if sp, ok := d.sys.(platform.SocketProtector); ok {
		o.Bind = wg.ProtectedBind(func(fd int) (err error) {
			defer caught(d.logf, "tunnel "+t.ID, &err) // wireguard-go's own goroutine
			return sp.ProtectSocket(fd)
		})
	}
	tun, err := wg.Open(ctx, t.Conf, o)
	if err != nil {
		return nil, err
	}
	kept := false
	defer func() {
		// Also when Protect panics: a session left behind would fight the
		// next one over the same key.
		if !kept {
			tun.Close()
		}
	}()
	var perr error
	for _, ep := range tun.Endpoints() {
		// A server on this machine is reached without leaving it.
		if ep.IsLoopback() {
			continue
		}
		perr = errors.Join(perr, d.protect(ep))
	}
	if perr != nil {
		return nil, perr
	}
	kept = true
	return wgTunnel{tun}, nil
}

func (d *Daemon) openOpenVPN(t config.Tunnel, logf func(string, ...any)) (running, error) {
	if !ovpn.Available {
		return nil, errors.New("this build of the helper has no OpenVPN support")
	}
	ctx, cancel := context.WithTimeout(d.life.ctx(), 30*time.Second)
	defer cancel()
	// Server names are looked up here, outside the capture (resolve.go).
	profile := resolveRemotes(ctx, t.Conf, d.lookup)
	tun, err := ovpn.Open(ctx, profile, ovpn.Options{
		Username: t.Username, Password: t.Password, Logf: logf,
		Protect: func(fd int, remote netip.Addr) error { return d.protectOpenVPN(t.ID, fd, remote) },
	})
	if err != nil {
		return nil, err
	}
	return ovpnTunnel{tun}, nil
}

// protectOpenVPN is called for an OpenVPN tunnel's own socket before it
// connects: it keeps it out of the capture, as openWireGuard does an
// endpoint.
func (d *Daemon) protectOpenVPN(id string, fd int, remote netip.Addr) (err error) {
	defer caught(d.logf, "tunnel "+id, &err) // the library's own goroutine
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
	return d.protect(remote)
}

// controlSocket keeps one of a tunnel library's own sockets out of the
// capture: the mark on Linux, a per-socket protect on phones.
func (d *Daemon) controlSocket(_, _ string, c syscall.RawConn) (err error) {
	defer caught(d.logf, "a tunnel's socket", &err) // the library's own goroutine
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

// snakeyTunnel is a snakey tunnel and its fast hop session, if that is on
// (fasthop.go).
type snakeyTunnel struct {
	*snakey.Tunnel
	fast *directPath
}

// snakeyWorks: the snakey library's own sockets can be kept out of the
// capture on every system: a route per server address (macOS, Protect),
// a mark (Linux) or a call per socket (phones), the last two through the
// library's Control hook.
func (d *Daemon) snakeyWorks() bool { return true }

func (d *Daemon) openSnakey(t config.Tunnel, logf func(string, ...any)) (running, error) {
	ctx, cancel := context.WithTimeout(d.life.ctx(), snakey.DialLimit)
	defer cancel()
	conf := d.snakeyConf(t)
	o := d.snakeyOptions(logf, false)
	o.OnInvite = func(next string) { d.takeInvite(t.ID, t.Conf, next) }
	tun, err := snakey.Open(ctx, conf, o)
	if err != nil {
		return nil, err
	}
	if !t.FastHop {
		return snakeyTunnel{Tunnel: tun}, nil
	}
	fast, err := d.openFast(t, tun)
	if err != nil {
		logf("fast hop: %v", err)
	}
	return snakeyTunnel{Tunnel: tun, fast: fast}, nil
}

// snakeyOptions are the options of the snakey sessions this device
// opens: their own sockets stay out of the capture. once: for a pass,
// good for one session.
func (d *Daemon) snakeyOptions(logf func(string, ...any), once bool) snakey.Options {
	var bind func(string, string, syscall.RawConn) error
	if lc, ok := d.sys.(platform.ListenControl); ok {
		bind = func(network, addr string, c syscall.RawConn) (err error) {
			defer caught(d.logf, "a tunnel's socket", &err) // the library's own goroutine
			return lc.ListenControl(network, addr, c)
		}
	}
	return snakey.Options{
		Logf:       logf,
		Bind:       bind,
		Resolve:    d.lookup,
		ResolveAll: d.lookupAll,
		Protect: func(a netip.Addr) (err error) {
			defer caught(d.logf, "a tunnel's server", &err) // the library's own goroutine
			if !a.IsValid() || a.IsLoopback() {
				return nil
			}
			// The router this network goes out through (a tunnel that
			// ends at it, at home: SetLocal) is reached on the link;
			// a host route to the gateway through itself would cut it off.
			if a.Unmap() == d.sys.Gateway().Unmap() {
				return nil
			}
			return d.protect(a)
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
// reconnects; after that the kill switch setting applies). Woken with
// no network, the tunnels wait for one instead: where the helper watches
// the network it looks again; elsewhere (phones) the state the app last
// gave with SetOnline stays.
func (d *Daemon) Woke(slept time.Duration) {
	changed := false
	if _, ok := d.sys.(platform.NetworkWatcher); ok {
		// The Mac may have woken up on another network, or on none: move
		// the routes first, so the tunnels' new sessions leave the right
		// way.
		var err error
		changed, err = d.refreshNetwork()
		if errors.Is(err, platform.ErrNoNetwork) {
			d.setOffline(true)
		} else {
			if err != nil {
				d.logf("network: %v", err)
			}
			d.setOffline(false)
			// Tunnels that failed or waited for a network try again.
			d.queueReopen()
		}
	} else {
		// Phones: only the app knows whether there is a network, and it
		// says so with SetOnline. A wake leaves that as it is; tunnels
		// that failed try again (reopenMissing does nothing offline).
		d.queueReopen()
	}
	// Windows ends a power request when the person puts the computer
	// to sleep.
	go d.renewAwake()
	d.mu.Lock()
	d.devices.Load().NetworkChanged()
	d.logf("awake after %v asleep: refreshing %d tunnel(s)", slept.Round(time.Second), len(d.tunnels))
	d.renewLocked(changed)
	d.mu.Unlock()
	if changed {
		// Only this look saw it, WatchNetwork's will not.
		d.rebindServer()
	} else if d.gw != nil {
		// Maybe on another network that looks the same.
		d.gw.NetworkChanged()
		d.srv.Recheck()
	}
}

// renewLocked gives every tunnel a new session (none while offline: they
// wait for the network) and forgets what was known about the network. moved:
// it is another one, not the same after a sleep.
// d.mu is held.
func (d *Daemon) renewLocked(moved bool) {
	// The router's home address may not be on this network.
	d.setLocalLocked(nil, nil)
	if !d.offline {
		until := time.Now().Add(Settle)
		for id, t := range d.tunnels {
			t.refresh()
			d.waitLocked()[id] = until
		}
		d.eng.SetWaiting(maps.Clone(d.waiting))
	}
	d.recheckLocked(moved)
	d.kickHealth()
	// Another network: it may be home, or no longer home.
	d.forgetRouterLocked()
	d.askAgain()
	d.eng.NetworkChanged()
	if d.cfg.RouterMatters() {
		d.eng.LookingHome() // first: the device has not left
	}
	d.eng.SetHome("", nil)
	if d.cfg.RouterMatters() {
		d.eng.AwaitHome()
	}
	d.away = nil
	d.eng.SetAwayDirect(nil)
	d.kickHome() // direct paths get the new network's router there
	d.asn.again()
}

// setOffline records whether the device has a network and tells the
// running tunnels: offline, they stop trying to connect; back online,
// those that are down connect at once. It reports whether the state
// changed.
func (d *Daemon) setOffline(off bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.offline == off {
		return false
	}
	d.offline = off
	if off {
		d.stopSpeedLocked()
		d.logf("no network: %d tunnel(s) wait for one", len(d.tunnels))
	} else {
		d.logf("network is back")
		d.devices.Load().NetworkChanged()
		d.asn.again()
	}
	for _, t := range d.tunnels {
		t.setOffline(off)
	}
	// No network: every tunnel waits for it, and nothing of a tunnel
	// policy goes out directly meanwhile (when the network comes back,
	// before the tunnels are). Back: the running ones get Settle to
	// connect again; the others wait until reopenMissing opened them.
	until := time.Time{}
	if !off {
		until = time.Now().Add(Settle)
	}
	for _, id := range used(d.cfg) {
		if t, _ := d.cfg.Tunnel(id); !t.Enabled {
			continue
		}
		if _, up := d.tunnels[id]; up || off {
			d.waitLocked()[id] = until
		}
	}
	d.eng.SetWaiting(maps.Clone(d.waiting))
	d.kickHealth()
	if !off {
		// With d.mu held, so that an open that fails from here on counts
		// as waiting (publish), not as failed.
		d.queueReopen()
	}
	return true
}

// waitLocked returns d.waiting, made when missing. d.mu is held.
func (d *Daemon) waitLocked() map[string]time.Time {
	if d.waiting == nil {
		d.waiting = map[string]time.Time{}
	}
	return d.waiting
}

// Settle is how long a tunnel counts as on its way after it started, or
// after the device woke up, changed network or got its network back:
// meanwhile a failed connection through it does not go out directly
// even where the kill switch is off. Long enough for one try of every
// protocol: the last one may be the one that works.
var Settle = snakey.DialLimit + 5*time.Second

// SetOnline is for systems where the app, not the helper, hears that
// the device lost its network or got one again (phones): offline, the
// tunnels stop trying to connect; back online they connect at once and
// connected mode looks at the network again.
func (d *Daemon) SetOnline(online bool) {
	if !d.setOffline(!online) || !online {
		return
	}
	d.mu.Lock()
	d.renewLocked(true)
	d.mu.Unlock()
}

func (d *Daemon) refreshNetwork() (bool, error) {
	w, ok := d.sys.(platform.NetworkWatcher)
	if !ok {
		return false, nil
	}
	return w.Refresh()
}

// settle is how long WatchNetwork waits after the system signalled a
// change before it looks: joining a network changes routes and
// addresses in several steps.
var settle = 300 * time.Millisecond

// WatchNetwork follows the real network: at once when the system says
// that routes or addresses changed, and every interval in any case.
// When the device moved to another network, the routes were moved by
// the platform; the tunnels then get new sessions at once, as after
// sleep, instead of waiting for their old ones to time out. With no
// network the tunnels stop trying until one comes back.
func (d *Daemon) WatchNetwork(ctx context.Context, every time.Duration) {
	w, ok := d.sys.(platform.NetworkWatcher)
	if !ok {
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
		case <-w.Changes():
			select {
			case <-ctx.Done():
				return
			case <-time.After(settle):
			}
			// Signals that came while settling are covered by this look.
			select {
			case <-w.Changes():
			default:
			}
		}
		changed, err := d.refreshNetwork()
		if errors.Is(err, platform.ErrNoNetwork) {
			d.setOffline(true)
			continue
		}
		if err != nil {
			// Logged once per outage, not every interval.
			if !failing {
				d.logf("network: %v", err)
			}
			failing = true
		} else {
			failing = false
		}
		back := d.setOffline(false)
		if changed {
			// Also has tunnels that failed try again.
			d.NetworkChanged()
		} else if back {
			// Tunnels that failed or waited for a network try again.
			d.queueReopen()
			if d.gw != nil {
				// The network that is back may be another with the
				// same numbers.
				d.gw.NetworkChanged()
				d.srv.Recheck()
			}
		}
	}
}

// NetworkChanged is called when the device moved to another real
// network (by WatchNetwork, or by the app where the operating system
// tells the app): the tunnels get new sessions at once, tunnels that
// are not running are opened again, and connected mode looks whether
// this network is home.
func (d *Daemon) NetworkChanged() {
	d.mu.Lock()
	d.logf("network changed: refreshing %d tunnel(s)", len(d.tunnels))
	d.renewLocked(true)
	// Tunnels that failed on the old network try again at once on the
	// new one (nothing happens while offline). With d.mu held, see
	// setOffline.
	d.queueReopen()
	d.mu.Unlock()
	d.devices.Load().NetworkChanged()
	d.rebindServer()
}
