package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
)

// Direct paths. When a policy hands its connections to one of a saved
// router's policies, and that policy goes out through a snakey tunnel of
// the router (the router says so: router.Policy.Direct), the device asks
// the router for a pass, the router asks its far server for it and hands
// back a token, and the device connects to the far server itself with
// that token (the person's flow: client -> router (request), router ->
// client (token), client -> server (one-time token)). The engine races
// that session against the router's way (engine/race.go).
//
// The far server knows this device by one pair of keys and lets it have one
// session: a second pass ends the first. So there is one path per router
// and tunnel, shared by all the router's policies and picked tunnels that
// go out through that tunnel now.
//
// The pass is kept valid by a heartbeat to the router every 20 s (the
// router cancels it after 2 minutes without one), it is good for one
// session (when the session ends the device asks for a new pass), and
// the token works only with this device's own keys, which never leave
// it (Identity, kept beside the configuration).
//
// At home the router is asked on the local network. Away, a policy that
// hands its connections to a saved router (ActionVia) whose place at
// that router is one of its policies gets a direct path too: the router
// is asked through the device's tunnel that ends at it (Router.Tunnel),
// at the address it had at home.

// DirectStatus is one direct path, for the app.
type DirectStatus struct {
	Router       string `json:"router"`        // saved router's key
	RouterName   string `json:"router_name"`   // and its name
	RouterPolicy string `json:"router_policy"` // the router's policy
	// RouterTunnel is the tunnel picked in that policy, by id, and
	// RouterTunnelName its name while the router uses it for the pick.
	RouterTunnel     string `json:"router_tunnel,omitempty"`
	RouterTunnelName string `json:"router_tunnel_name,omitempty"`
	// Away: asked through the device's tunnel to the router.
	Away bool `json:"away,omitempty"`
	// State: "asking" (for a pass), "connecting", "up" or "waiting"
	// (after a failure, until the next try).
	State    string `json:"state"`
	Protocol string `json:"protocol,omitempty"`
	Error    string `json:"error,omitempty"`
	// Since is when the session came up (State "up").
	Since time.Time `json:"since,omitzero"`
	// RouterMS and DirectMS are the smoothed connect times of each way,
	// and the wins how often each way was faster (engine.RaceStat).
	engine.RaceStat
}

// directSpec is a direct path the configuration and the router ask for.
type directSpec struct {
	router     string // saved router's key
	routerName string
	policy     router.Policy // as picked (router.Policy.Pick)
	tunnel     string        // the pick, "" for none
	tunnelName string
	away       bool
	client     *router.Client
	// own, instead of a router: a snakey tunnel of the device whose server
	// passes traffic on to others (fasthop.go). policy.Name is its name.
	own *ownPass
}

// key tells what the path is for: one router policy or pick at one place.
func (s directSpec) key() string { return s.at() + engine.RouteKey(s.policy.Name, s.tunnel) }

// pathKey tells which path that is: the server is that of the tunnel in
// use. A router that does not say which one gets a path per policy.
func (s directSpec) pathKey() string {
	if s.policy.Active == "" {
		return s.at() + "policy\x00" + s.policy.Name
	}
	return s.at() + "tunnel\x00" + s.policy.Active
}

func (s directSpec) at() string {
	if s.away {
		return "away\x00" + s.router + "\x00"
	}
	return "home\x00" + s.router + "\x00"
}

type directs struct {
	mu     sync.Mutex
	paths  map[string]*directPath
	store  *directStore
	closed bool // the daemon stopped: no new paths
	// asks says when each saved router is due to be asked through the
	// tunnel to it (askAway); askGen changes when all are due again, so
	// a failure from before that does not count. stopAsk (nil: askAway
	// is not at it) ends the asking under way.
	asks    map[string]askTurn
	askGen  int
	stopAsk context.CancelFunc
	// fast are the keys of the tunnels' fast hop sessions (fasthop.go).
	fast map[string]*snakey.Identity
}

// askTurn is when a saved router is asked next, and how long the wait
// after its last failure was (0: it answered).
type askTurn struct {
	next time.Time
	wait time.Duration
}

// directStore is kept in a file beside the configuration: this device's
// keys for passes, the address of each saved router's API, for asking it
// away from home, and the names of the policies it offered when last
// seen, for the app to show there.
type directStore struct {
	Identity *snakey.Identity    `json:"identity,omitempty"`
	Routers  map[string]string   `json:"routers,omitempty"` // key -> address:port
	Offered  map[string][]string `json:"offered,omitempty"` // key -> policy names
}

// passesFile is added to the configuration's path for the directStore.
const passesFile = ".passes"

func (d *Daemon) directFile() string {
	if d.path == "" {
		return ""
	}
	return d.path + passesFile
}

// readDirectStore reads the store's file; what cannot be read is empty.
func readDirectStore(file string) *directStore {
	s := &directStore{}
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, s)
	}
	return s
}

// offeredBy returns what the saved routers of cfg offered when last seen.
func (s *directStore) offeredBy(cfg *config.Config) map[string][]string {
	var out map[string][]string
	for _, r := range cfg.Routers {
		if names, ok := s.Offered[r.Key]; ok {
			if out == nil {
				out = map[string][]string{}
			}
			out[r.Key] = append([]string{}, names...)
		}
	}
	return out
}

func (d *Daemon) offeredBy(cfg *config.Config) map[string][]string {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	return d.directStoreLocked().offeredBy(cfg)
}

// directStoreLocked loads the store once; d.direct.mu is held.
func (d *Daemon) directStoreLocked() *directStore {
	if d.direct.store != nil {
		return d.direct.store
	}
	s := &directStore{}
	if f := d.directFile(); f != "" {
		s = readDirectStore(f)
	}
	if s.Routers == nil {
		s.Routers = map[string]string{}
	}
	if s.Offered == nil {
		s.Offered = map[string][]string{}
	}
	d.direct.store = s
	return s
}

func (d *Daemon) saveDirectStoreLocked() {
	f := d.directFile()
	// Once stopped, the file may be another daemon's already.
	if f == "" || d.direct.closed {
		return
	}
	b, _ := json.MarshalIndent(d.direct.store, "", "  ")
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		d.logf("passes: %v", err)
		return
	}
	if err := os.Rename(tmp, f); err != nil {
		d.logf("passes: %v", err)
	}
}

// passIdentity returns this device's keys for passes, made on first use.
func (d *Daemon) passIdentity() (*snakey.Identity, error) {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	s := d.directStoreLocked()
	if s.Identity.Valid() {
		return s.Identity, nil
	}
	name, _ := os.Hostname()
	if name == "" {
		name = "snake app"
	}
	id, err := snakey.NewIdentity(name)
	if err != nil {
		return nil, err
	}
	s.Identity = id
	d.saveDirectStoreLocked()
	return id, nil
}

// rememberRouter keeps the API address of a saved router that answered,
// and the names of the policies it offers.
func (d *Daemon) rememberRouter(key string, addr netip.AddrPort, policies []router.Policy) {
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		names = append(names, p.Name)
	}
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	s := d.directStoreLocked()
	had, ok := s.Offered[key]
	if s.Routers[key] == addr.String() && ok && slices.Equal(had, names) {
		return
	}
	s.Routers[key], s.Offered[key] = addr.String(), names
	d.saveDirectStoreLocked()
}

// forgetRoutersLocked drops what is kept of routers that are not saved
// any more. d.direct.mu is held.
func (d *Daemon) forgetRoutersLocked(cfg *config.Config) {
	s := d.directStoreLocked()
	n := len(s.Routers) + len(s.Offered)
	gone := func(key string) bool {
		_, ok := cfg.SavedRouter(key)
		return !ok
	}
	maps.DeleteFunc(s.Routers, func(key, _ string) bool { return gone(key) })
	maps.DeleteFunc(s.Offered, func(key string, _ []string) bool { return gone(key) })
	if len(s.Routers)+len(s.Offered) != n {
		d.saveDirectStoreLocked()
	}
}

func (d *Daemon) routerAddr(key string) (netip.AddrPort, bool) {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	ap, err := netip.ParseAddrPort(d.directStoreLocked().Routers[key])
	return ap, err == nil
}

// setDirects starts the direct paths in want and stops the others. It
// returns the path each spec uses, by its key.
func (d *Daemon) setDirects(want []directSpec) map[string]*directPath {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	if d.direct.paths == nil {
		d.direct.paths = map[string]*directPath{}
	}
	if d.direct.closed {
		want = nil
	}
	users := map[string][]directSpec{}
	for _, s := range want {
		users[s.pathKey()] = append(users[s.pathKey()], s)
	}
	out := map[string]*directPath{}
	for k, us := range users {
		sort.Slice(us, func(i, j int) bool { return us[i].key() < us[j].key() })
		p := d.direct.paths[k]
		if p == nil {
			// The policy moved to another tunnel, and a path with a
			// session through that one is there: the router moves a
			// policy that keeps everybody on one tunnel when it gives
			// the pass.
			for old, o := range d.direct.paths {
				if users[old] == nil && o.through(us) {
					p = o
					delete(d.direct.paths, old)
					break
				}
			}
		}
		if p == nil {
			p = d.startDirect(us)
		} else {
			p.update(us)
		}
		d.direct.paths[k] = p
		for _, s := range us {
			out[s.key()] = p
		}
	}
	for k, p := range d.direct.paths {
		if users[k] == nil {
			p.stop()
			delete(d.direct.paths, k)
		}
	}
	return out
}

// Directs lists the direct paths, for the app: one entry for each router
// policy or pick that uses one.
func (d *Daemon) Directs() []DirectStatus {
	d.direct.mu.Lock()
	paths := make([]*directPath, 0, len(d.direct.paths))
	for _, p := range d.direct.paths {
		paths = append(paths, p)
	}
	d.direct.mu.Unlock()
	races := d.eng.RaceStats()
	out := []DirectStatus{}
	for _, p := range paths {
		for _, st := range p.statuses() {
			st.RaceStat = races[p.RaceName()]
			if !slices.Contains(out, st) {
				out = append(out, st)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RouterName != out[j].RouterName {
			return out[i].RouterName < out[j].RouterName
		}
		if out[i].RouterPolicy != out[j].RouterPolicy {
			return out[i].RouterPolicy < out[j].RouterPolicy
		}
		return out[i].RouterTunnel < out[j].RouterTunnel
	})
	return out
}

// stopDirects stops every direct path for good (the daemon stops).
func (d *Daemon) stopDirects() {
	d.direct.mu.Lock()
	d.direct.closed = true
	if d.direct.stopAsk != nil {
		d.direct.stopAsk()
	}
	d.direct.mu.Unlock()
	d.setDirects(nil)
}

// directPath is one direct session with a router tunnel's far server,
// renewed with a new pass each time it ends. It is an engine.Tunnel:
// Has is false while no session is up.
type directPath struct {
	d      *Daemon
	cancel context.CancelFunc

	mu    sync.Mutex
	spec  directSpec   // the one passes are asked for
	users []directSpec // all that use the path, that one among them
	via   string       // the router's tunnel the pass is for
	tun   *snakey.Tunnel
	state string
	err   string
	since time.Time
	kick  chan struct{}
	// hops is how many servers further on the next pass may be for;
	// carries and skips are the pass's in use (snakey.PassCarries,
	// PassSkips), and rx and tx what its earlier sessions counted.
	hops    int
	carries func(netip.Addr) bool
	skips   int
	rx, tx  uint64
	idle    bool // no network: asks nothing (setOffline)
	// fell: a server further on gave a pass but could not be reached, so
	// hops was lowered. anew: the network changed since, so the next
	// session needs a new pass, for the last server again (moved).
	fell, anew bool
	moves      int       // how often the network changed or was lost
	tried      time.Time // when a pass was asked for last
	slow       time.Time // until then new connections go the other way
	done       chan struct{}
}

// Retry waits after a failed try: doubled from RetryMin up to RetryMax.
var (
	directRetryMin = 5 * time.Second
	directRetryMax = 2 * time.Minute
	directAgain    = time.Second // after a session that was up
	// A session that ended is tried again with the same pass for the
	// pass's grace time less directGraceMargin, every directRejoinEvery.
	directGraceMargin = 5 * time.Second
	directRejoinEvery = time.Second
	directGraceMax    = 5 * time.Minute // the pass's server says how long
	// directAskAgain is the wait after an answer that will not change by
	// itself. Someone who looks at the path has it asked at once.
	directAskAgain = 20 * time.Minute
)

func (d *Daemon) startDirect(us []directSpec) *directPath {
	ctx, cancel := context.WithCancel(context.Background())
	p := &directPath{d: d, cancel: cancel, spec: us[0], users: us, state: "asking", hops: maxHops, kick: make(chan struct{}, 1), done: make(chan struct{})}
	go p.run(ctx)
	return p
}

// update gives the path the latest way to ask its router; a path that
// waits after a failure tries again now (the network may have changed). The
// next pass is asked for the same router policy as long as it uses the path.
func (p *directPath) update(us []directSpec) {
	p.mu.Lock()
	next := us[0]
	for _, u := range us {
		if u.key() == p.spec.key() {
			next = u
		}
	}
	p.spec, p.users = next, us
	p.mu.Unlock()
	p.retry()
}

// retry has a path that waits after a failure try again now.
func (p *directPath) retry() {
	p.mu.Lock()
	waiting := p.state == "waiting"
	p.mu.Unlock()
	if waiting {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

// through reports whether the path's pass is for the tunnel that us use,
// at the same place.
func (p *directPath) through(us []directSpec) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.via != "" && p.via == us[0].policy.Active && p.spec.at() == us[0].at()
}

// RaceName names the path in the engine's race statistics.
func (p *directPath) RaceName() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spec.pathKey()
}

func (p *directPath) stop() { p.cancel() }

// statuses is the state of the path for each of its users.
func (p *directPath) statuses() (out []DirectStatus) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.users {
		st := DirectStatus{Router: u.router, RouterName: u.routerName, RouterPolicy: u.policy.Name,
			RouterTunnel: u.tunnel, RouterTunnelName: u.tunnelName, Away: u.away,
			State: p.state, Error: p.err}
		if p.state == "up" && p.tun != nil {
			st.Protocol, st.Since = p.tun.Protocol(), p.since
		}
		out = append(out, st)
	}
	return out
}

// directOf is the path that connections of this place on a saved router
// use, nil for none.
func (d *Daemon) directOf(router string, pl config.Place, away bool) *directPath {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	for _, p := range d.direct.paths {
		if p.usedBy(router, pl, away) {
			return p
		}
	}
	return nil
}

func (p *directPath) usedBy(router string, pl config.Place, away bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.users, func(u directSpec) bool {
		return u.router == router && u.policy.Name == pl.RouterPolicy && u.tunnel == pl.RouterTunnel && u.away == away
	})
}

// name is the router policy passes are asked for, for the log.
func (p *directPath) name() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spec.policy.Name
}

func (p *directPath) set(state string, err error) {
	p.mu.Lock()
	p.state = state
	if err != nil {
		p.err = err.Error()
	} else if state == "up" {
		p.err = ""
	}
	p.mu.Unlock()
}

// drop takes the session out of use and returns it. state, if not "", is
// the new one.
func (p *directPath) drop(state string) *snakey.Tunnel {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.tun
	if p.tun = nil; state != "" {
		p.state = state
	}
	if t != nil {
		st := t.Stats()
		p.rx, p.tx = p.rx+st.Rx, p.tx+st.Tx
	}
	return t
}

func (p *directPath) isAnew() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.anew
}

func (p *directPath) moveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.moves
}

// adopt puts a session in use (none if t is nil), unless the network
// changed since moves was read, or a new pass is due: then it says false.
func (p *directPath) adopt(t *snakey.Tunnel, moves int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idle || p.anew || p.moves != moves {
		return false
	}
	if t != nil {
		p.tun, p.state, p.err, p.since = t, "up", "", time.Now()
	}
	return true
}

func (p *directPath) isIdle() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.idle
}

func (p *directPath) current() *snakey.Tunnel {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != "up" {
		return nil
	}
	return p.tun
}

// DialContext implements engine.Tunnel.
func (p *directPath) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t := p.current()
	if t == nil {
		return nil, errors.New("the direct session is not up")
	}
	return t.DialContext(ctx, network, address)
}

// Has implements engine.Tunnel.
func (p *directPath) Has(dst netip.Addr) bool {
	p.mu.Lock()
	t, carries := p.tun, p.carries
	if p.state != "up" {
		t = nil
	}
	p.mu.Unlock()
	return t != nil && t.Has(dst) && carries(dst)
}

// DNS implements engine.Tunnel.
func (p *directPath) DNS() []netip.Addr {
	if t := p.current(); t != nil {
		return t.DNS()
	}
	return nil
}

func (p *directPath) run(ctx context.Context) {
	defer close(p.done)
	wait, said := directRetryMin, ""
	for ctx.Err() == nil {
		if p.isIdle() {
			p.set("waiting", errOffline)
			// Again after setOffline looked: it may have ended meanwhile.
			for p.isIdle() && ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case <-p.kick:
				}
			}
			continue
		}
		up, err := p.once(ctx)
		if ctx.Err() != nil {
			break
		}
		_, lasting := err.(lastingNo)
		if err != nil {
			// Partly the words of a server.
			err = errors.New(cleanText(err.Error(), 200))
			if text := err.Error(); text != said {
				said = text
				p.d.logf("direct to %q: %v", p.name(), err)
			}
		}
		p.set("waiting", err)
		// A session that was up ending is no failure (the server went
		// away, or the network changed): ask again at once. Failures
		// wait longer each time.
		sleep := wait
		if up {
			sleep, wait, said = directAgain, directRetryMin, ""
		} else if lasting {
			sleep, wait = directAskAgain, directRetryMin
		} else {
			wait = min(wait*2, directRetryMax)
		}
		select {
		case <-ctx.Done():
		case <-time.After(sleep):
		case <-p.kick:
		}
	}
	p.mu.Lock()
	if p.tun != nil {
		p.tun.Close()
		p.tun = nil
	}
	p.mu.Unlock()
}

// once asks for a pass, connects with it and keeps it alive until the
// session ends. up says whether the session came up.
func (p *directPath) once(ctx context.Context) (up bool, err error) {
	defer caught(p.d.logf, "a direct session", &err)
	p.mu.Lock()
	s, hops := p.spec, p.hops
	p.tried, p.anew = time.Now(), false
	p.mu.Unlock()
	id, err := s.identity(p.d)
	if err != nil {
		return false, err
	}
	p.set("asking", nil)
	pass, err := s.ask(ctx, id, hops)
	if err != nil {
		p.mu.Lock()
		p.hops, p.fell = maxHops, false
		p.mu.Unlock()
		return false, err
	}
	skips := snakey.PassSkips(pass.Token)
	p.mu.Lock()
	p.via, p.skips, p.carries = pass.Tunnel, skips, snakey.PassCarries(pass.Token)
	p.mu.Unlock()
	if pass.Tunnel != "" && pass.Tunnel != s.policy.Active {
		// The router moved the policy for this pass: another path may
		// have a session with that server already.
		p.d.kickHome()
	}
	// Whatever happens next, the pass is ended at the router.
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.giveBack(cctx, pass.ID)
	}()
	conf, err := snakey.FromPass(pass.Token, id)
	if err != nil {
		return false, err
	}
	conf.Passthrough = s.own != nil && s.own.passthrough
	p.set("connecting", nil)
	// open makes one session with the pass. Open makes the first try
	// before it returns; with Once a failed try is the end.
	open := func() (*snakey.Tunnel, error) {
		octx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		o := p.d.snakeyOptions(func(f string, a ...any) {
			p.d.logf("direct to %q: "+f, append([]any{s.policy.Name}, a...)...)
		}, true)
		protect := o.Protect
		o.Protect = func(a netip.Addr) error {
			if err := p.d.passAddress(a); err != nil {
				return err
			}
			return protect(a)
		}
		tun, err := snakey.Open(octx, conf.Text(), o)
		if err != nil {
			return nil, err
		}
		if tun.Stats().Connected.IsZero() {
			prob := tun.Problem()
			if prob == "" {
				prob = "the far server did not answer"
			}
			tun.Close()
			return nil, errors.New(prob)
		}
		return tun, nil
	}
	// connect opens a session and puts it in use. moved: the network
	// changed or was lost meanwhile, so the try says nothing about the
	// server, and a session it made belongs to the network before.
	connect := func() (t *snakey.Tunnel, moved bool, err error) {
		moves := p.moveCount()
		t, err = open()
		if moved = !p.adopt(t, moves); moved {
			if t != nil {
				t.Close()
			}
			return nil, true, err
		}
		if err == nil {
			p.d.logf("direct to %q: up (%s), pass %s", s.policy.Name, t.Protocol(), short(pass.ID))
		}
		return t, false, err
	}
	tun, moved, err := connect()
	p.mu.Lock()
	// One that cannot be reached from here: next the server before it, if
	// that would still skip one. Else, and once that session ended, the
	// last one again.
	switch {
	case moved:
		p.hops, p.fell = maxHops, false
	case err == nil:
		p.hops, p.fell = maxHops, p.fell && hops < maxHops
	case skips > 0 && (s.own == nil || skips > 1):
		p.hops, p.fell = skips-1, true
	default:
		p.hops, p.fell = maxHops, false
	}
	p.mu.Unlock()
	if moved {
		return true, nil // no failure: a new pass, soon
	}
	if err != nil {
		return false, err
	}
	defer func() {
		if t := p.drop(""); t != nil {
			t.Close()
		}
	}()
	// The pass stays good for a while after a session ended (a network
	// change, a short outage): connect again with it meanwhile, a little
	// short of the server's time. Connections go through the router
	// until the session is back.
	grace := min(snakey.PassGrace(pass.Token), directGraceMax) - directGraceMargin
	rejoin := func() *snakey.Tunnel {
		if old := p.drop("connecting"); old != nil {
			old.Close()
		}
		for end := time.Now().Add(grace); time.Now().Before(end) && ctx.Err() == nil && !p.isAnew(); {
			if !p.isIdle() {
				if t, _, _ := connect(); t != nil {
					return t
				}
			}
			select {
			case <-ctx.Done():
			case <-time.After(directRejoinEvery):
			}
		}
		return nil
	}

	every := time.Duration(pass.HeartbeatSeconds) * time.Second
	if every <= 0 {
		every = 20 * time.Second
	}
	timeout := time.Duration(pass.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	heard := time.Now()
	for {
		select {
		case <-ctx.Done():
			return true, nil
		case <-tun.Done():
			if tun = rejoin(); tun == nil {
				return true, errors.New("the direct session ended")
			}
		case <-tick.C:
			if p.isIdle() {
				continue
			}
			hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			alive, err := s.renew(hctx, pass.ID)
			cancel()
			switch {
			case err == nil && !alive && s.own != nil:
				return true, errors.New("the tunnel's server ended the pass")
			case err == nil && !alive:
				return true, errors.New("the router ended the pass")
			case err == nil:
				heard = time.Now()
			case time.Since(heard) > timeout:
				// The router has cancelled the pass by now.
				if s.own != nil {
					return true, fmt.Errorf("the pass could not be renewed for %v: %w", timeout, err)
				}
				return true, fmt.Errorf("no heartbeat reached the router for %v: %w", timeout, err)
			}
		}
	}
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// lookDirect works out the direct paths for the network the device is
// on and tells the engine. home is the router the device is at (nil
// when away); routes are the at-home router routes, which get their
// Direct set here.
func (d *Daemon) lookDirect(ctx context.Context, cfg *config.Config, home *homeRouter, routes map[string]engine.RouterRoute) {
	var want []directSpec
	var away []awayDirect
	if home != nil {
		for key, rr := range routes {
			if s, ok := home.used[key]; ok && s.policy.Direct && rr.Mark != nil {
				want = append(want, s)
			}
		}
	} else {
		away = d.awayDirects(ctx, cfg)
		for _, a := range away {
			want = append(want, a.spec)
		}
	}
	paths := d.setDirects(want)
	if home != nil {
		for key, rr := range routes {
			if s, ok := home.used[key]; ok {
				if p := paths[s.key()]; p != nil {
					rr.Direct = p
					routes[key] = rr
				}
			}
		}
		d.mu.Lock()
		d.away = nil
		d.eng.SetAwayDirect(nil)
		d.mu.Unlock()
		return
	}
	m := map[int]awayPath{}
	for _, a := range away {
		if p := paths[a.spec.key()]; p != nil {
			m[a.use.policy] = awayPath{a.use, p}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg == nil {
		return // closed meanwhile
	}
	d.away = m
	d.keepAwayLocked(d.cfg)
}

// keepAwayLocked gives the engine the direct paths away from home that lead
// where cfg sends their policies now: another profile may have another exit.
// d.mu is held.
func (d *Daemon) keepAwayLocked(cfg *config.Config) {
	if len(d.away) == 0 {
		d.eng.SetAwayDirect(nil)
		return
	}
	now := awayUses(cfg)
	m := map[int]engine.Tunnel{}
	for policy, p := range d.away {
		if slices.Contains(now, p.use) {
			m[policy] = p.path
		}
	}
	d.eng.SetAwayDirect(m)
}

// awayDirect is a direct path away from home and the device's policy
// whose connections race on it.
type awayDirect struct {
	spec directSpec
	use  awayUse
}

// awayUse is where a policy of the device hands its connections away from
// home: a saved router's policy (rp), and the tunnel picked in it.
type awayUse struct {
	router string
	rp     string
	tunnel string
	policy int
}

type awayPath struct {
	use  awayUse
	path engine.Tunnel
}

// homeRouter is the saved router the device is at.
type homeRouter struct {
	key    string
	client *router.Client
	used   map[string]directSpec // the direct path of each route, by its key
}

// askThroughTunnel asks a saved router who it is through the device's
// tunnel that ends at it, at the address it had at home, and remembers
// what it offers. Only an answer signed with its saved key counts.
func (d *Daemon) askThroughTunnel(ctx context.Context, saved config.Router) (*router.Client, router.Hello, bool) {
	addr, ok := d.routerAddr(saved.Key)
	if !ok || saved.Tunnel == "" {
		return nil, router.Hello{}, false
	}
	d.mu.Lock()
	tun := d.tunnels[saved.Tunnel]
	d.mu.Unlock()
	if tun == nil {
		return nil, router.Hello{}, false
	}
	cl := router.New(addr, func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
		return tun.DialContext(ctx, network, dst.String())
	})
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d.direct.mu.Lock()
	gen := d.direct.askGen
	d.direct.mu.Unlock()
	h, err := cl.Hello(ctx, 0)
	ok = err == nil && h.Key == saved.Key
	d.asked(saved.Key, gen, ok)
	if !ok {
		return nil, router.Hello{}, false
	}
	d.rememberRouter(saved.Key, addr, h.Info.Policies)
	return cl, h, true
}

// asked sets when a router is asked next: in askEvery when it answered,
// else after a wait that doubles from askRetry up to askEvery.
func (d *Daemon) asked(key string, gen int, answered bool) {
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	if gen != d.direct.askGen {
		return
	}
	if d.direct.asks == nil {
		d.direct.asks = map[string]askTurn{}
	}
	wait, next := time.Duration(0), askEvery
	if !answered {
		wait = min(max(2*d.direct.asks[key].wait, askRetry), askEvery)
		next = wait
	}
	d.direct.asks[key] = askTurn{time.Now().Add(next), wait}
}

// askEvery is how often a router that is not on this network is asked
// for its policies through the tunnel to it, and askRetry the first wait
// after it did not answer.
const (
	askEvery = 10 * time.Minute
	askRetry = 30 * time.Second
)

// askAway asks the saved routers the device is not at for their policies,
// in the background, so the app can offer them everywhere. Offline and
// while paused it asks nothing.
func (d *Daemon) askAway(cfg *config.Config, home *homeRouter) {
	_, paused := d.eng.Paused()
	d.mu.Lock()
	idle := paused || d.offline || d.closed
	d.mu.Unlock()
	d.direct.mu.Lock()
	defer d.direct.mu.Unlock()
	d.forgetRoutersLocked(cfg)
	if idle || d.direct.stopAsk != nil || d.direct.closed {
		return
	}
	var ask []config.Router
	for _, r := range cfg.Routers {
		if r.Tunnel != "" && (home == nil || home.key != r.Key) && !time.Now().Before(d.direct.asks[r.Key].next) {
			ask = append(ask, r)
		}
	}
	if len(ask) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.direct.stopAsk = cancel
	go func() {
		defer cancel()
		for _, r := range ask {
			if ctx.Err() != nil {
				break
			}
			d.askThroughTunnel(ctx, r)
		}
		d.direct.mu.Lock()
		d.direct.stopAsk = nil
		d.direct.mu.Unlock()
	}()
}

// askAgain makes every router due: the network changed, or the person
// wants to know now.
func (d *Daemon) askAgain() {
	d.direct.mu.Lock()
	d.direct.asks = nil
	d.direct.askGen++
	d.direct.mu.Unlock()
	d.followsAgain()
}

// awayUses are the uses of the policies that run away from home now.
func awayUses(cfg *config.Config) (uses []awayUse) {
	prof, _ := cfg.ProfileAt("")
	for _, p := range cfg.Policies {
		if !cfg.On(p, prof) {
			continue
		}
		p = cfg.EffectiveIn(p, prof)
		pl := cfg.PlaceOf(p, "")
		if pl.Action != config.ActionVia || pl.Via == "" {
			continue
		}
		at := cfg.PlaceOf(p, pl.Via)
		if at.Action != config.PlaceRouterPolicy || at.RouterPolicy == "" {
			continue
		}
		uses = append(uses, awayUse{pl.Via, at.RouterPolicy, at.RouterTunnel, p.ID})
	}
	return uses
}

// awayDirects: away from home, each policy that hands its connections
// to a saved router (via) whose place at that router is one of its
// policies, when that policy is direct, gets a direct path; the router
// is asked through the device's tunnel to it.
func (d *Daemon) awayDirects(ctx context.Context, cfg *config.Config) (out []awayDirect) {
	uses := awayUses(cfg)
	if len(uses) == 0 {
		return nil
	}
	// One look per router.
	looked := map[string]map[string]router.Policy{}
	clients := map[string]*router.Client{}
	for _, u := range uses {
		if _, done := looked[u.router]; done {
			continue
		}
		looked[u.router] = nil
		saved, ok := cfg.SavedRouter(u.router)
		if !ok {
			continue
		}
		cl, h, ok := d.askThroughTunnel(ctx, saved)
		if !ok {
			continue
		}
		pols := map[string]router.Policy{}
		for _, rp := range h.Info.Policies {
			pols[rp.Name] = rp
		}
		looked[u.router], clients[u.router] = pols, cl
	}
	for _, u := range uses {
		rp, ok := looked[u.router][u.rp]
		rp, name, _ := rp.Pick(u.tunnel)
		if !ok || !rp.Direct {
			continue
		}
		saved, _ := cfg.SavedRouter(u.router)
		out = append(out, awayDirect{directSpec{router: u.router, routerName: saved.Name, policy: rp, tunnel: u.tunnel, tunnelName: name, away: true, client: clients[u.router]}, u})
	}
	return out
}
