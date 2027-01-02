// Package engine is the core's data path: it takes the connections
// package capture hands over, asks package decide where each one goes,
// and carries it there: directly, through one of the device's tunnels,
// or nowhere.
package engine

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/rdns"
	"github.com/irisariuan/snake-core/shared/securedns"
	"github.com/irisariuan/snake-core/tag"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Platform is what the operating system shim provides.
type Platform interface {
	// DialDirect opens a connection that leaves through the real
	// network, outside the captured path.
	DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error)
	// App finds the program that owns the connection from src to dst
	// (network is "tcp" or "udp"). An unknown program is the zero App.
	App(network string, src, dst netip.AddrPort) config.App
}

// Tunnel is a running tunnel (package wg implements it).
type Tunnel interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Has(dst netip.Addr) bool
	DNS() []netip.Addr
}

// Record is one decided connection, for the UI.
type Record struct {
	Time    time.Time  `json:"time"`
	Network string     `json:"network"`
	App     config.App `json:"app"`
	Dst     string     `json:"dst"`
	Name    string     `json:"name,omitempty"`
	// ReverseName is the reverse DNS name of an address without a Name, if
	// a rule with matchreversedns=1 has had it looked up.
	ReverseName string         `json:"reverse_name,omitempty"`
	Verdict     decide.Verdict `json:"verdict"`
	Via         string         `json:"via"`             // "direct", "block" or the tunnel id
	Error       string         `json:"error,omitempty"` // why it could not be carried
	// Lookup: a name lookup (DNS) the device answered, not a connection.
	// Dst is the server the program asked; Via is where the question
	// went; Answers are the addresses in the reply.
	Lookup  bool     `json:"lookup,omitempty"`
	Answers []string `json:"answers,omitempty"`
	// Resolver is the resolver that was asked last (AskOwn); not valid
	// when none was.
	Resolver netip.AddrPort `json:"-"`
	// Abandoned: the program gave up on this attempt while the outside
	// connection was being opened, usually because another attempt (to
	// another address of the same name) connected first. Not a failure.
	Abandoned bool `json:"abandoned,omitempty"`
	// NoAnswer: the connection opened and the program sent something,
	// and nothing has come back for NoAnswerAfter. The far side took
	// the connection and stays silent: a server that hangs, or a
	// router that pretends to accept what it blocks. It is taken back
	// when an answer does arrive.
	NoAnswer bool `json:"no_answer,omitempty"`
	// Intercepted: Snake opened the connection up on the way
	// (config.Config.MITM).
	Intercepted bool `json:"intercepted,omitempty"`
	// Conn is what the requests in an intercepted connection name it by
	// (inspect.Event.Conn).
	Conn uint64 `json:"conn,omitempty"`
	// seq names the record in the list, to change it later.
	seq uint64
	// TookMS is how long the device took to answer the program, in
	// milliseconds: for a connection the outside connection's setup,
	// for a lookup the whole question and answer.
	TookMS int64 `json:"took_ms,omitempty"`
	// Straight: the connection went on this device's own session with
	// the far server of the router's tunnel (a pass), not through the
	// router. Via still names the router's policy or tunnel.
	Straight bool `json:"straight,omitempty"`
	// Elsewhere: no tunnel was taken because all that are up come out in
	// other countries than the policy's (for Way).
	Elsewhere bool `json:"-"`
	// NoQUIC: a QUIC connection was refused so that the program takes TCP,
	// which Snake can intercept (for Way).
	NoQUIC bool `json:"-"`
	// Faked: Snake answered it itself, by a fake: line (for Way).
	Faked bool `json:"-"`
	// Way is the phrase for the way it went, filled in by the daemon
	// for the app (daemon/way.go); "" for a lookup.
	Way string `json:"way,omitempty"`
}

// took sets TookMS from the record's time to now.
func (r *Record) took() {
	if r.TookMS == 0 && !r.Time.IsZero() {
		r.TookMS = time.Since(r.Time).Milliseconds()
	}
}

// Stats are running totals.
type Stats struct {
	Direct, Tunnel, Blocked, Failed uint64
	DNS                             uint64
	// Extension counts the connections that came by Flow; they are
	// counted above as well.
	Extension uint64
}

// Engine implements capture.Handler.
type Engine struct {
	led  ledCache
	open openFlows
	plat Platform

	mu      sync.RWMutex
	dec     *decide.Engine
	tunnels map[string]Tunnel
	// waiting are tunnels expected to be usable soon (SetWaiting), by
	// id, until when; setCh is closed and replaced at every Set and
	// SetWaiting, for connections that wait for a tunnel.
	waiting map[string]time.Time
	setCh   chan struct{}

	// at is the key of the saved router whose network the device is
	// on ("" away) and home the routes to that router's policies, by
	// name; see SetHome.
	home map[string]RouterRoute
	// awayDirect: per policy id, a direct path raced against ActionVia.
	awayDirect map[int]Tunnel
	races      raceStats
	at         string
	// placed is the last known place (HomeKnown), and looking says that it is not
	// known whether at is right.
	placed  string
	looking bool
	// turned are the policies that the last change of the network is to turn on, until
	// they are (Turned); last is where the device was before Snake started (nil: that is
	// not known).
	turned []int
	last   *string
	// homeBy: see AwaitHome (zero: not waiting).
	homeBy time.Time

	// pause: see Pause.
	pause Pause

	// health: see SetHealth. use is when each tunnel was last used, and
	// lastUse when any was.
	health  map[string]Health
	first   map[int]string
	useMu   sync.Mutex
	use     map[string]Use
	lastUse time.Time

	secure secureDNS
	// sniffed is what is remembered of connections that said their own
	// name (sniff.go).
	sniffed sniffed
	// calls is which policy carries an app's calls (webrtc.go).
	calls calls
	// held are blocked connections left open (hold.go).
	held held
	// mitm intercepts HTTPS (intercept.go); nil: never.
	mitm *mitm.Proxy

	// said is what extensions said lately (extension.go).
	said ask.Kept

	names *names
	// reverse are the reverse DNS names of addresses (reverse.go).
	reverse rdns.Cache
	// sessions is what the policies' if:, route: and drop[...]: rules
	// remember between connections.
	sessions *decide.Sessions
	zone     atomic.Pointer[time.Location] // SetZone
	// devNames are names learned from lookups of the snakey server's
	// devices, one cache per device. They are kept apart so that a
	// device (which may ask any resolver it likes) cannot change how
	// this computer's or another device's connections are matched.
	devMu    sync.Mutex
	devNames map[string]*names
	devSwept time.Time // when deviceNames last looked for devices that are gone

	// virtual are resolver addresses that exist only inside the
	// capture; lookups sent there go to one of real() (SetResolvers).
	virtual []netip.Addr
	real    func() []netip.Addr

	// devices names the devices of this device's snakey server by
	// tunnel address (SetDevices); nil: none.
	devices atomic.Pointer[func(netip.Addr) (string, bool)]
	// strangers: see SetStrangers.
	strangers atomic.Pointer[func(netip.Addr) bool]
	// clients: see SetClients.
	clients atomic.Pointer[func(netip.Addr) bool]
	// own: see SetOwn.
	own atomic.Pointer[func(netip.Addr) bool]

	direct, tunnel, blocked, failed, dns, extension atomic.Uint64

	rmu  sync.Mutex
	recs []Record
	rpos int
	rseq uint64

	// DialTimeout bounds one outside connection attempt.
	DialTimeout time.Duration
	// HoldTimeout is how long a new connection waits for a tunnel that
	// is still starting (SetWaiting) before it is refused.
	HoldTimeout time.Duration
	// UDPIdle ends a UDP conversation with no datagrams.
	UDPIdle time.Duration
	// udpBuffer is the length of the buffer each direction of a UDP
	// conversation waits with. A longer datagram is lost, and the
	// conversation gets one that holds them all.
	udpBuffer int
}

// udpBuffer: nothing is lost, but on an iPhone, which gives the whole core
// about 50 MB, a conversation takes no more than it is likely to need: Apple's
// systems send no datagram over 9216 bytes unless told to
// (net.inet.udp.maxdgram).
func udpBuffer(goos string) int {
	if goos == "ios" {
		return 9216 + 1
	}
	return udpMax
}

// udpMax is longer than any datagram.
const udpMax = 65535

const recordsKept = 500

// New makes an engine with no policies: everything goes out directly
// until Set is called.
func New(p Platform) *Engine {
	sessions := decide.NewSessions()
	// share= names a device of this computer's server as device: rules do
	// (SetDevices). On a phone there are none.
	sessions.Member = strings.EqualFold
	e := &Engine{
		plat:     p,
		dec:      decide.New(config.Default(), nil),
		tunnels:  map[string]Tunnel{},
		names:    newNames(namesMax(runtime.GOOS)),
		sessions: sessions,
		devNames: map[string]*names{},
		recs:     make([]Record, 0, recordsKept),
		// Not the numbers of a run before, which an app may still show.
		rseq:        uint64(max(time.Now().UnixMilli(), 1)),
		DialTimeout: 10 * time.Second,
		HoldTimeout: 10 * time.Second,
		UDPIdle:     60 * time.Second,
		udpBuffer:   udpBuffer(runtime.GOOS),
		setCh:       make(chan struct{}),
	}
	sessions.Now = e.Now
	sessions.Cut = e.cutSoon
	return e
}

// SetZone says in which time zone the device is, for rules that go by the time of
// day. Before that it is what Go found at the start: on phones that is UTC.
func (e *Engine) SetZone(z *time.Location) { e.zone.Store(z) }

// Now is the time in the device's zone.
func (e *Engine) Now() time.Time {
	now := time.Now()
	if z := e.zone.Load(); z != nil {
		now = now.In(z)
	}
	return now
}

// Clock lets rules with on time(...) do what is due after from and until to, and
// gives back which policies they turn on or off, and in which profile.
func (e *Engine) Clock(from, to time.Time) (turns []decide.Turn, profile int) {
	e.mu.RLock()
	dec, at, looking := e.dec, e.placed, e.unplaced()
	e.mu.RUnlock()
	return dec.Clock(e.sessions, from, to, at, looking)
}

// Timed: there are such rules. looking: it is not known yet on which network the
// device is.
func (e *Engine) Timed() (some, looking bool) {
	e.mu.RLock()
	dec, looking := e.dec, e.unplaced()
	e.mu.RUnlock()
	return dec.Timed(), looking
}

// Sessions is what the policies' rules remember between connections.
func (e *Engine) Sessions() *decide.Sessions { return e.sessions }

// namesOf is the names an address was looked up by, as app sees them:
// a device sees its own (devices') lookups first, then this computer's.
// shared: see namesFor.
func (e *Engine) namesOf(app config.App, network string, dst netip.AddrPort) (_ []string, shared bool) {
	if app.Device != "" {
		if c, shared := e.namesFor(app, e.deviceNames(app.Device), network, dst); c != nil {
			return c, shared
		}
	}
	return e.namesFor(app, e.names, network, dst)
}

// aliasOf is the CNAME chain of name as app's lookups found it (see
// namesOf).
func (e *Engine) aliasOf(app config.App, name string) aliasEntry {
	if app.Device != "" {
		if c := e.deviceNames(app.Device).alias(name); c.chain != nil {
			return c
		}
	}
	return e.names.alias(name)
}

// deviceNamesMax: names kept per device of the snakey server.
const deviceNamesMax = 10000

// deviceNames is the name cache of one device of the snakey server.
func (e *Engine) deviceNames(device string) *names {
	e.devMu.Lock()
	defer e.devMu.Unlock()
	n, now := e.devNames[device], time.Now()
	if n == nil {
		n = newNames(deviceNamesMax)
		e.devNames[device] = n
	}
	n.given = now
	if now.Sub(e.devSwept) >= tidyEvery {
		// In gateway mode a device without a name goes by its address, and
		// devices take new ones all the time: those of the past go. Not one that
		// was asked for just now: what a lookup found may be on its way into it.
		e.devSwept = now
		maps.DeleteFunc(e.devNames, func(_ string, n *names) bool { return now.Sub(n.given) >= tidyEvery && n.empty() })
	}
	return n
}

// SetDevices names the devices of this device's snakey server (package
// server) by their tunnel address: a connection from one of them has
// that device as its app (config.App.Device) instead of a program of
// this device. nil: none.
func (e *Engine) SetDevices(f func(netip.Addr) (string, bool)) {
	if f == nil {
		e.devices.Store(nil)
		return
	}
	e.devices.Store(&f)
}

// SetStrangers gives the engine a test for source addresses that may
// not use it (gateway mode: forwarded packets from far away). Their
// connections are refused. nil: every source may.
func (e *Engine) SetStrangers(f func(netip.Addr) bool) {
	if f == nil {
		e.strangers.Store(nil)
		return
	}
	e.strangers.Store(&f)
}

// SetClients gives the engine a test for the addresses of this
// computer's VPN servers' clients. A device's connection to one is
// refused: the clients are not each other's network, nor another
// server's devices'. This computer's own programs may reach them. nil:
// there are none.
func (e *Engine) SetClients(f func(netip.Addr) bool) {
	if f == nil {
		e.clients.Store(nil)
		return
	}
	e.clients.Store(&f)
}

// isClient tells the addresses of the VPN servers' clients (SetClients).
func (e *Engine) isClient(a netip.Addr) bool {
	f := e.clients.Load()
	return f != nil && (*f)(a.Unmap())
}

// SetOwn gives the engine a test for this computer's own addresses. The
// server lets no device connect to one, and a redirect: rule leads none
// there. This computer's own programs may be. nil: there are no devices.
func (e *Engine) SetOwn(f func(netip.Addr) bool) {
	if f == nil {
		e.own.Store(nil)
		return
	}
	e.own.Store(&f)
}

// isOwn tells this computer's own addresses (SetOwn).
func (e *Engine) isOwn(a netip.Addr) bool {
	f := e.own.Load()
	return f != nil && (*f)(a.Unmap())
}

// who finds who opened a connection, or refuses it (a stranger, see
// SetStrangers, or a device on its way to a VPN server's client, see
// SetClients). Devices and strangers are told apart before the
// platform is asked about programs, which can cost (Linux reads /proc).
func (e *Engine) who(network string, src, dst netip.AddrPort) (config.App, bool) {
	a := src.Addr().Unmap()
	if f := e.devices.Load(); f != nil {
		if name, ok := (*f)(a); ok {
			if e.isClient(dst.Addr()) {
				return config.App{}, false
			}
			return config.App{Device: name}, true
		}
	}
	if f := e.strangers.Load(); f != nil && (*f)(a) {
		return config.App{}, false
	}
	return e.plat.App(network, src, dst), true
}

// Set swaps in a compiled configuration and the running tunnels.
// Connections already open keep their route, but for those that a redirect:
// rule leads elsewhere now or a rule cuts (ledopen.go).
func (e *Engine) Set(dec *decide.Engine, tunnels map[string]Tunnel) {
	e.set(func() { e.dec, e.tunnels = dec, tunnels })
	e.led.forgetFailed()
	e.open.letGo()
	go e.endLed()
}

// Rules is the compiled configuration in use.
func (e *Engine) Rules() *decide.Engine {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dec
}

// SetTunnels is Set for the running tunnels alone: the configuration stays
// as it was compiled.
func (e *Engine) SetTunnels(tunnels map[string]Tunnel) {
	e.set(func() { e.tunnels = tunnels })
}

func (e *Engine) set(change func()) {
	e.mu.Lock()
	change()
	tunnels := e.tunnels
	e.notifyLocked()
	e.mu.Unlock()
	e.secure.keep(tunnels)
	e.sniffed.forgetRefusals()
}

// SetWaiting names the tunnels that are expected to be usable soon,
// each until when (the zero time: until the next SetWaiting): starting,
// waiting for a network, or reconnecting after the device changed
// network or woke up. While a policy's tunnel waits, the policy never
// falls back to going out directly, whatever its kill switch says: its
// connections and lookups wait for the tunnel (up to HoldTimeout) or
// are refused. The kill switch's fallback is for a tunnel that failed,
// not for one that is on its way.
func (e *Engine) SetWaiting(w map[string]time.Time) {
	e.mu.Lock()
	e.waiting = w
	e.notifyLocked()
	e.mu.Unlock()
}

// notifyLocked wakes connections that wait for a tunnel. e.mu is held.
func (e *Engine) notifyLocked() {
	close(e.setCh)
	e.setCh = make(chan struct{})
}

// waitingLocked reports whether tunnel id is expected soon. e.mu is held.
func (e *Engine) waitingLocked(id string, now time.Time) bool {
	if until, ok := e.waiting[id]; ok && (until.IsZero() || now.Before(until)) {
		return true
	}
	return e.unplaced() && e.tunnels[id] == nil && e.dec.Lifts(id)
}

// SetResolvers names resolver addresses that exist only inside the
// capture (what the apps were given as their resolver) and where the
// real network's resolvers are found. Call it before the capture starts.
func (e *Engine) SetResolvers(virtual []netip.Addr, real func() []netip.Addr) {
	e.virtual, e.real = virtual, real
}

// resolver turns a virtual resolver address into a real one. ok is
// false when dst is virtual and the real network has no resolver.
func (e *Engine) resolver(dst netip.AddrPort) (netip.AddrPort, bool) {
	virtual := false
	for _, v := range e.virtual {
		if v == dst.Addr().Unmap() {
			virtual = true
		}
	}
	if !virtual {
		return dst, true
	}
	all := e.real()
	// The same address family first: the network that has it surely
	// carries it.
	for _, a := range all {
		if a.Unmap().Is4() == dst.Addr().Unmap().Is4() {
			return netip.AddrPortFrom(a.Unmap(), dst.Port()), true
		}
	}
	if len(all) > 0 {
		return netip.AddrPortFrom(all[0].Unmap(), dst.Port()), true
	}
	return dst, false
}

// RouterRoute is how connections of one of the device's policies are
// handed to the home router: marked for a policy of the router.
type RouterRoute struct {
	// Name of the router's policy.
	Name string
	// TunnelName is the name of the tunnel picked in that policy, ""
	// when the connections go by the policy's own.
	TunnelName string
	// Mark is put on each connection. The zero Mark means the router
	// does not offer the policy (any more): the kill switch decides.
	Mark func(dst netip.AddrPort) (tag.Mark, error)
	// Direct, when set, is this device's own session with the far
	// server of the policy's tunnel (a pass from the router), raced
	// against the router's way (race.go). Its Has is false while it is
	// not connected.
	Direct Tunnel
}

// RouteKey is the key of a route in SetHome: the router policy's name and
// the tunnel picked in it, "" for none.
func RouteKey(policy, tunnel string) string {
	if tunnel == "" {
		return policy
	}
	return policy + "\x00" + tunnel
}

// SetAwayDirect gives, per policy id, a direct path to race against the
// policy's way through a saved router's tunnel away from that router's
// network (ActionVia whose place at that router is one of its policies).
func (e *Engine) SetAwayDirect(m map[int]Tunnel) {
	e.mu.Lock()
	e.awayDirect = m
	e.mu.Unlock()
}

// SetHome says on which saved router's network the device is (its key,
// "" for none) and how to reach that router's policies the device's
// policies use there (by RouteKey). Each policy does
// what it says for that place.
func (e *Engine) SetHome(at string, routes map[string]RouterRoute) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.setHomeLocked(at, routes)
}

func (e *Engine) setHomeLocked(at string, routes map[string]RouterRoute) {
	e.at, e.home = at, routes
	e.homeBy = time.Time{}
	e.notifyLocked()
	e.lookAgain()
}

// At is the key of the saved router whose network the device is on, "" for
// none.
func (e *Engine) At() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.at
}

// HomeWait is how long new connections wait for the answer to "is this
// network home?" after AwaitHome.
var HomeWait = 3 * time.Second

// NetworkChanged forgets what was found out about the network the device
// was on.
func (e *Engine) NetworkChanged() {
	e.sniffed.forgetRefusals()
	e.names.forgetResolvers()
	e.led.forgetFailed()
}

// AwaitHome says that the network changed and SetHome will follow
// shortly with what it is. Until then (HomeWait at most) new connections
// and lookups wait instead of being decided as away from home: decided
// at once, a connection meant for the home router would be refused by
// its kill switch, or leave another way, in the moment the network is
// looked at again.
func (e *Engine) AwaitHome() {
	e.mu.Lock()
	e.homeBy = time.Now().Add(HomeWait)
	e.looking = true
	e.mu.Unlock()
}

// LookingHome says that it is not known yet on which network the device is, and
// HomeKnown will follow, but nothing waits: as when a router was just saved.
func (e *Engine) LookingHome() {
	e.mu.Lock()
	e.looking = true
	e.mu.Unlock()
}

// SetLast says where the device was when Snake ran last: the key of a saved router, "" for
// none. Call it before the first HomeKnown.
func (e *Engine) SetLast(at string) {
	e.mu.Lock()
	e.last = &at
	e.mu.Unlock()
}

// HomeKnown is SetHome once the network was looked at. Rules in Hiss that start
// when the device comes to a network or leaves it go by this: SetHome also has ""
// while nobody knows yet. What they set is there before any connection is decided
// by the new place.
//
// It gives back which policies they turn on or off and in which profile, for the caller
// to do. Until those to turn on are on (Turned), it counts as not known where the
// device is, so that nothing goes out past them.
func (e *Engine) HomeKnown(at string, routes map[string]RouterRoute) (turns []decide.Turn, profile int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	from := e.placed
	turns, profile = e.dec.Joined(e.sessions, from, at)
	if e.last != nil {
		// What rules set is not kept, so for that the device comes from nowhere. The
		// switches of the policies are as they were left.
		from, e.last = *e.last, nil
		turns, profile = e.dec.Joined(decide.NewSessions(), from, at)
	}
	if from != at {
		e.turned = slices.DeleteFunc(e.turned, func(id int) bool {
			return slices.ContainsFunc(turns, func(t decide.Turn) bool { return t.ID == id })
		})
	}
	for _, t := range turns {
		if t.On && !slices.Contains(e.turned, t.ID) { // also one that is on: it may be about to go off
			e.turned = append(e.turned, t.ID)
		}
	}
	e.placed, e.looking = at, false
	e.setHomeLocked(at, routes)
	return turns, profile
}

// unplaced: it counts as not known where the device is. e.mu is held.
func (e *Engine) unplaced() bool { return e.looking || len(e.turned) > 0 }

// Placed is the last known place, as At; known false: it is being looked for.
func (e *Engine) Placed() (at string, known bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.placed, !e.unplaced()
}

// Turned says that what HomeKnown gave back is done, and that the ways for it are there
// (SetHome).
func (e *Engine) Turned() {
	e.mu.Lock()
	if len(e.turned) > 0 {
		e.turned = nil
		e.notifyLocked()
		e.lookAgain()
	}
	e.mu.Unlock()
}

// Pause is a pause of routing: until Until (zero: until resumed), every
// connection and lookup goes out directly, as if no policy existed.
// KeepKill leaves policies with the kill switch on as they are.
type Pause struct {
	On       bool
	Until    time.Time
	KeepKill bool
}

// Active reports whether the pause holds at t.
func (p Pause) Active(t time.Time) bool {
	return p.On && (p.Until.IsZero() || t.Before(p.Until))
}

// SetPause starts (p.On) or ends a pause.
func (e *Engine) SetPause(p Pause) {
	e.mu.Lock()
	e.pause = p
	e.mu.Unlock()
	e.held.closeAll()
	e.open.letGo()
	now := time.Now()
	if !p.Active(now) {
		go e.endLed()
		return
	}
	if !p.Until.IsZero() {
		time.AfterFunc(p.Until.Sub(now), e.endLed) // does nothing in a pause begun since
	}
	if e.mitm != nil {
		e.mitm.EndFakes()
	}
}

// Paused returns the pause, if it still holds.
func (e *Engine) Paused() (Pause, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.pause, e.pause.Active(time.Now())
}

// Stats returns the totals.
func (e *Engine) Stats() Stats {
	return Stats{Direct: e.direct.Load(), Tunnel: e.tunnel.Load(), Blocked: e.blocked.Load(), Failed: e.failed.Load(), DNS: e.dns.Load(), Extension: e.extension.Load()}
}

// Records returns the newest decided connections, oldest first.
func (e *Engine) Records() []Record {
	e.rmu.Lock()
	defer e.rmu.Unlock()
	out := make([]Record, 0, len(e.recs))
	out = append(out, e.recs[e.rpos:]...)
	return append(out, e.recs[:e.rpos]...)
}

// recordLookup keeps a name lookup in the list without counting it as
// a connection (Stats.DNS counts lookups).
func (e *Engine) recordLookup(r Record) {
	r.took()
	e.rmu.Lock()
	defer e.rmu.Unlock()
	e.keep(r)
}

// recordAbandoned keeps an attempt the program gave up on in the list
// without counting it as a connection or a failure.
func (e *Engine) recordAbandoned(r Record) {
	r.took()
	e.rmu.Lock()
	defer e.rmu.Unlock()
	e.keep(r)
}

func (e *Engine) record(r Record) uint64 {
	r.took()
	switch {
	case r.Error != "":
		e.failed.Add(1)
	case r.Via == "block":
		e.blocked.Add(1)
	case r.Via == "direct":
		e.direct.Add(1)
	default:
		e.tunnel.Add(1)
	}
	e.rmu.Lock()
	defer e.rmu.Unlock()
	return e.keep(r)
}

// NoAnswerAfter is how long a connection may stay without a first
// answer to what the program sent before its record says so.
var NoAnswerAfter = 10 * time.Second

// setNoAnswer changes the NoAnswer mark of a kept record.
func (e *Engine) setNoAnswer(seq uint64, v bool) {
	e.change(seq, func(r *Record) { r.NoAnswer = v })
}

// change changes a kept record, if it is still in the list.
func (e *Engine) change(seq uint64, f func(*Record)) {
	e.rmu.Lock()
	defer e.rmu.Unlock()
	for i := range e.recs {
		if e.recs[i].seq == seq {
			f(&e.recs[i])
			return
		}
	}
}

// keep adds a record to the ring and returns its seq; e.rmu is held.
func (e *Engine) keep(r Record) uint64 {
	e.rseq++
	r.seq = e.rseq
	return e.keepLocked(r)
}

func (e *Engine) keepLocked(r Record) uint64 {
	if len(e.recs) < recordsKept {
		e.recs = append(e.recs, r)
		return r.seq
	}
	e.recs[e.rpos] = r
	e.rpos = (e.rpos + 1) % recordsKept
	return r.seq
}

// route is a decided way out.
type route struct {
	v    decide.Verdict
	via  string // "direct", "block" or a tunnel id
	tuns []namedTunnel
	// thenDirect: when no tunnel carries it, go out directly (no kill
	// switch).
	thenDirect bool
	// perhaps are ways to try before going out directly, as an extension
	// failed (decide.Verdict.Perhaps). None of them goes out directly itself.
	perhaps []route
	// router: at home, hand the connection to this policy of the router.
	router *RouterRoute
	// lost: the router's policy this connection needs is not offered.
	lost string
	// skipped says, per tunnel of the policy that cannot carry this
	// connection, why not.
	skipped []string
	// missed: a tunnel of the policy is up, but does not carry this address.
	missed bool
	// each is how long each way may take, 0: DialTimeout.
	each time.Duration
	// elsewhere: tunnels are up, but none comes out in the policy's
	// country.
	elsewhere bool
	// held are the policy's tunnels that are not usable now but
	// expected soon (SetWaiting): the connection waits for them and
	// never goes out directly meanwhile.
	held []string
	// hold: one of the policy's tunnels is expected soon, so the
	// connection never goes out directly.
	hold bool
	// closed: a private address, and a tunnel of the policy is up. The
	// connection goes through it or not at all.
	closed bool
	// kept: routing is paused, but not for the policies with a kill switch,
	// and none of those takes the flow by its own rules.
	kept bool
	// direct is a second way raced against the first (race.go), named
	// directName in the race statistics.
	direct     Tunnel
	directName string
	// still (lookups only): see unchanged, from just before this was chosen.
	still func() bool
	// said is what extensions said about it (decide.Flow.Extensions).
	said *ruleset.Said
}

type namedTunnel struct {
	id string
	t  Tunnel
	// other: it asks as OtherDNS, not for the policy: its own resolver.
	other bool
	// as, if not nil, is the verdict it asks by (route.perhaps).
	as *decide.Verdict
}

// LocalName is what the records name as the policy of a connection to
// a device on the network this one is connected to.
const LocalName = "Local Network"

// Near reports whether a is a private address on a network the device is
// on now.
func (e *Engine) Near(a netip.Addr) bool {
	if !config.Private(a) {
		return false
	}
	n, ok := e.plat.(interface{ OnNetwork(netip.Addr) bool })
	return ok && n.OnNetwork(a)
}

// private reports whether r carries a private address that only
// "all traffic" took: nothing says which network it is on.
func private(r *route, dst netip.Addr) bool { return r.v.Rule == decide.RuleAll && config.Private(dst) }

// plan decides a flow and lists the ways to try, in order.
// Where an extension failed it is the more protected way (weighLocked).
func (e *Engine) plan(f decide.Flow) route {
	f.Extensions = e.answers(f, func(f decide.Flow) { e.planNow(f, false) })
	e.mu.RLock()
	defer e.mu.RUnlock()
	opening := f.Network != ""
	r := e.weighLocked(e.planLocked(f, opening), f)
	r.said = f.Extensions
	if opening {
		e.movedLocked()
	}
	return r
}

// planOr says where the rules send a flow, for all that goes by them, where an
// extension that failed counts as one that said no. opening: the connection is
// about to be opened, so what is decided is remembered. It may ask extensions,
// so e.mu is not held. Their triggers wait for plan.
func (e *Engine) planOr(f decide.Flow, opening bool) route {
	f.Extensions = e.looks(f, func(f decide.Flow) { e.planNow(f, false) })
	return e.planNow(f, opening)
}

// planNow is planOr by what f.Extensions says.
func (e *Engine) planNow(f decide.Flow, opening bool) route {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.planLocked(f, opening)
}

func (e *Engine) planLocked(f decide.Flow, opening bool) route {
	f.Near = e.Near(f.Dst)
	f.At, f.Unplaced = e.at, e.unplaced()
	paused := e.pause.Active(time.Now())
	f.Sessions, f.Opening, f.KillOnly = e.sessions, opening, paused
	// A connection to a device on the network this one is connected to
	// goes there as it is, whatever the policies say. Such connections
	// do not come here at all on the systems that can tell (the
	// network's own route wins over the capture's); the one exception
	// is a resolver on that network, most often the router, whose
	// address is routed here for its lookups. Without this an app with
	// a policy could reach every device at home but the router.
	if f.Network != "" && f.Dst.IsValid() {
		if l, ok := e.plat.(interface{ OnLink(netip.Addr) bool }); ok && l.OnLink(f.Dst) {
			return route{v: decide.Verdict{Action: config.ActionDirect, PolicyName: LocalName}, via: "direct"}
		}
	}
	var v decide.Verdict
	if !paused || e.pause.KeepKill {
		v = e.dec.Decide(f)
		if f.Network != "udp" { // of a datagram nothing says that it did not arrive
			v = e.led.working(v, f.Port)
		}
	}
	if f.Into != "" && v.Action != config.ActionBlock {
		v = v.Likely(false) // where an extension failed, the way it may have wanted
	}
	if f.Into != "" && v.Matched && v.Action == config.ActionDirect && f.Lead.IsPrivate() {
		v.Redirect, v.RedirectPort, v.Else = f.Into, 0, nil // its address turned out to be one of this network
	} else if f.Into != "" && viaTunnel(v) {
		// Not directly: the policy says nothing about that site then, and
		// its own may have a kill switch (elsewhere.go).
		v.Redirect, v.RedirectPort, v.Else, v.KillSwitch = f.Into, 0, nil, true
	}
	if paused && !v.Matched {
		return route{v: decide.Verdict{Action: config.ActionDirect, PolicyName: "Paused", Unanswered: v.Unanswered, Perhaps: v.Perhaps}, via: "direct", kept: e.pause.KeepKill}
	}
	if f.Lead.IsValid() && v.Action != config.ActionBlock {
		// As above: a device on this network is reached as it is.
		if l, ok := e.plat.(interface{ OnLink(netip.Addr) bool }); ok && l.OnLink(f.Lead) {
			v.Action, v.Perhaps = config.ActionDirect, nil
			return route{v: v, via: "direct"}
		}
		return e.routeLocked(v, f.Lead)
	}
	return e.routeLocked(v, f.Dst)
}

// weighLocked is r, where a flow goes by the rules, or where an extension that
// failed could have sent it, if that is more protected: through a tunnel with a
// kill switch, or through any before it goes out directly. That is all that is
// added to what a no gives, so a failure lets nothing out that a no does not.
// e.mu is held.
//
// What goes to the network that the device is on stays there, as kill switches
// leave it alone too: an extension that is not allowed yet would cut off the
// printer.
func (e *Engine) weighLocked(r route, f decide.Flow) route {
	if len(r.v.Perhaps) == 0 || f.Dst.IsValid() && e.Near(f.Dst) {
		return r
	}
	switch {
	case f.Lookup && (r.via == "block" || r.router != nil): // goes on, or directly (answerIn)
	case r.via == "block", r.router != nil && r.v.KillSwitch, r.router == nil && guardOf(r) == guarded:
		return r
	}
	dst := f.Dst
	if f.Lead.IsValid() {
		dst = f.Lead
	}
	for _, v := range r.v.Perhaps {
		if f.Lookup && v.Action == config.ActionRouter {
			continue // the router's resolver is asked directly
		}
		w := e.routeLocked(v, dst)
		if v.KillSwitch {
			return w
		}
		if guardOf(w) == unguarded || r.router != nil && !f.Lookup {
			continue // it has no tunnel now, or r does not go out directly
		}
		w.thenDirect = false
		if id := e.dec.OtherDNS(e.at); f.Lookup && e.tunnels[id] != nil && (!r.v.Matched || r.via == "block") {
			w.held = nil // no wait: that one can ask
		}
		r.perhaps = append(r.perhaps, w)
	}
	return r
}

// open reports whether r may end in a direct connection.
func (r *route) open() bool { return r.via == "direct" || r.thenDirect }

// waits reports whether nothing can carry r now but a tunnel is on its way.
func (r *route) waits() bool {
	if len(r.tuns) > 0 {
		return false
	}
	held := len(r.held) > 0
	if r.open() || r.router != nil { // that one's perhaps are of a lookup
		for _, w := range r.perhaps {
			if w.router != nil || len(w.tuns) > 0 {
				return false
			}
			held = held || len(w.held) > 0
		}
	}
	return held
}

// taken is the verdict of the way in r.perhaps that carried a flow through via,
// else r's.
func (r *route) taken(via string) decide.Verdict {
	if !slices.ContainsFunc(r.tuns, func(nt namedTunnel) bool { return nt.id == via }) {
		for _, w := range r.perhaps {
			if w.via == via || slices.ContainsFunc(w.tuns, func(nt namedTunnel) bool { return nt.id == via }) {
				return w.v
			}
		}
	}
	return r.v
}

// routeLocked lists the ways of a verdict for a flow to dst (not valid: a
// lookup). e.mu is held.
func (e *Engine) routeLocked(v decide.Verdict, dst netip.Addr) route {
	r := route{v: v}
	switch v.Action {
	case config.ActionBlock:
		r.via = "block"
	case config.ActionRouter:
		rr, ok := e.home[RouteKey(v.RouterPolicy, v.RouterTunnel)]
		switch {
		case ok && rr.Mark != nil:
			r.router = &rr
			r.via = "router:" + rr.Name
			r.v.RouterTunnelName = rr.TunnelName
			r.direct, r.directName = rr.Direct, raceName(rr.Direct, rr.Name)
		case v.KillSwitch, slices.Contains(e.turned, v.Policy): // its ways are only made once it is on
			r.via = "block"
			r.lost = v.RouterPolicy
		default:
			r.via = "direct"
		}
	case config.ActionTunnel:
		now := time.Now()
		hold := false
		wrong := 0
		for _, id := range v.Tunnels {
			t, ok := e.tunnels[id]
			if ok {
				// Nothing to wait for either.
				if why := e.wrongCountryLocked(v, id, t); why != "" {
					r.skipped = append(r.skipped, id+" "+why)
					r.closed = r.closed || private(&r, dst) && !neverUp(t)
					wrong++
					continue
				}
			}
			if e.waitingLocked(id, now) {
				hold = true
				if !ok {
					r.held = append(r.held, id)
					r.skipped = append(r.skipped, id+" is still connecting")
					continue
				}
			}
			switch {
			case !ok:
				r.skipped = append(r.skipped, id+" is not connected")
			case private(&r, dst) && !carries(t, dst):
				r.closed, r.missed = true, true
				r.skipped = append(r.skipped, id+" does not lead to "+dst.String()+" (its AllowedIPs leave it out)")
			case dst.IsValid() && !t.Has(dst):
				r.missed = true
				r.closed = r.closed || private(&r, dst) && !neverUp(t)
				fam := "IPv6"
				if dst.Unmap().Is4() {
					fam = "IPv4"
				}
				why := "has no " + fam + " address"
				// A tunnel that knows better says so (snakey: the
				// server's routes do not cover the destination).
				if w, ok := t.(interface{ WhyNot(netip.Addr) string }); ok {
					if said := w.WhyNot(dst); said != "" {
						why = said
					}
				}
				r.skipped = append(r.skipped, id+" "+why)
			default:
				r.tuns = append(r.tuns, namedTunnel{id: id, t: t})
			}
		}
		if wrong > 0 {
			e.noteWanted()
		}
		r.elsewhere = wrong > 0 && len(r.tuns)+len(r.held) == 0
		e.orderLocked(v, r.tuns)
		// A private address behind a tunnel that is up is another
		// device on the network here, or nothing: what was meant for
		// home does not go there because home did not answer.
		r.closed = r.closed || private(&r, dst) && len(r.tuns) > 0
		r.thenDirect = !v.KillSwitch && !hold && !r.closed
		r.hold = hold
		if v.Via != "" {
			// The way past the router ends at the server its policy uses:
			// the router's own networks are not there.
			if t := e.awayDirect[v.Policy]; t != nil && !private(&r, dst) {
				r.direct, r.directName = t, raceName(t, "via:"+v.Via)
			}
		}
	default:
		r.via = "direct"
	}
	return r
}

// carries reports whether t sends packets for a anywhere. A WireGuard
// tunnel drops what its AllowedIPs leave out without a word.
func carries(t Tunnel, a netip.Addr) bool {
	c, ok := t.(interface{ Carries(netip.Addr) bool })
	return !ok || c.Carries(a)
}

// errClosed: see route.closed.
var errClosed = errors.New("this private address is not on the network the device is on, and no tunnel of the policy leads to it")

var errKill = errors.New("no tunnel is usable and the kill switch is on")

// errHeld: a policy without kill switch whose tunnel is on its way does
// not go out directly meanwhile.
var errHeld = errors.New("the tunnel is still connecting; the connection was not let out directly meanwhile")

// planWait plans a flow; when the policy's tunnels are all still
// starting, it waits up to HoldTimeout for one of them first.
func (e *Engine) planWait(f decide.Flow) route {
	r, _ := e.planWaitIf(context.Background(), f, func(*route) bool { return true })
	return r
}

// awaitHome waits while it is being found out whether this network is home,
// no longer than ctx. It returns setCh as it was before what holds then.
func (e *Engine) awaitHome(ctx context.Context) <-chan struct{} {
	for {
		e.mu.RLock()
		ch := e.setCh
		home := time.Until(e.homeBy)
		e.mu.RUnlock()
		if home <= 0 || ctx.Err() != nil {
			return ch
		}
		select {
		case <-ch:
		case <-time.After(home):
		case <-ctx.Done():
		}
	}
}

// planWaitIf is planWait, no longer than ctx, for a route that use, which
// may take tunnels away from it, has to accept: ok is false, at once, when
// it does not.
func (e *Engine) planWaitIf(ctx context.Context, f decide.Flow, use func(*route) bool) (_ route, ok bool) {
	deadline := time.Now().Add(e.HoldTimeout)
	for {
		ch := e.awaitHome(ctx)
		var still func() bool
		if f.Lookup {
			still = e.unchanged()
		}
		r := e.plan(f)
		r.still = still
		if !use(&r) {
			return r, false
		}
		left := time.Until(deadline)
		if !r.waits() || left <= 0 || ctx.Err() != nil {
			return r, true
		}
		select {
		case <-ch:
		case <-time.After(left):
		case <-ctx.Done():
		}
	}
}

// dial opens the outside connection for a route. It returns the way it
// went out, and whether it went on the direct path to the far server
// (race.go).
func (e *Engine) dial(ctx context.Context, r route, network string, dst netip.AddrPort) (net.Conn, string, bool, error) {
	if r.direct != nil && dst.IsValid() && r.direct.Has(dst.Addr()) {
		usual := func(ctx context.Context) (net.Conn, string, error) { return e.dialUsual(ctx, r, network, dst) }
		// What a direct connection is recorded as going through: the
		// router's policy, or away the tunnel to the router.
		via := r.via
		if via == "" && len(r.tuns) > 0 {
			via = r.tuns[0].id
		}
		if network == "tcp" {
			return e.race(ctx, r.directName, via, usual, r.direct, dst)
		}
		if e.races.preferDirect(r.directName) {
			dctx, cancel := context.WithTimeout(ctx, e.DialTimeout)
			c, err := r.direct.DialContext(dctx, network, dst.String())
			cancel()
			if err == nil {
				return c, via, true, nil
			}
		}
	}
	c, via, err := e.dialUsual(ctx, r, network, dst)
	return c, via, false, err
}

// dialUsual opens the outside connection the route's usual way.
func (e *Engine) dialUsual(ctx context.Context, r route, network string, dst netip.AddrPort) (net.Conn, string, error) {
	if r.via == "direct" {
		return e.dialLast(ctx, r, network, dst)
	}
	if r.router != nil {
		m, err := r.router.Mark(dst)
		if err != nil {
			return nil, "block", noWay{err}
		}
		c, err := e.dialDirect(tag.With(ctx, m), network, dst)
		return c, r.via, err
	}
	tried := append([]string(nil), r.skipped...)
	each := cmp.Or(r.each, e.DialTimeout)
	for _, nt := range r.tuns {
		dctx, cancel := context.WithTimeout(ctx, each)
		c, err := nt.t.DialContext(dctx, network, dst.String())
		cancel()
		if err != nil && r.closed {
			// A device that is not there says nothing about the tunnel.
			e.noteUse(nt.id, nil)
		} else {
			e.noteUse(nt.id, err)
		}
		if err == nil {
			return c, nt.id, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("no answer within %v", each)
		}
		tried = append(tried, "through "+nt.id+": "+err.Error())
	}
	if r.thenDirect {
		return e.dialLast(ctx, r, network, dst)
	}
	if !r.v.KillSwitch && (len(r.held) > 0 || len(r.tuns) > 0 && r.hold) {
		if len(tried) == 0 {
			return nil, "block", errHeld
		}
		return nil, "block", fmt.Errorf("%w (%s)", errHeld, strings.Join(tried, "; "))
	}
	if len(r.tuns) == 0 && r.closed && !r.v.KillSwitch {
		return nil, "block", fmt.Errorf("%w (%s)", errClosed, strings.Join(tried, "; "))
	}
	if len(r.tuns) == 0 {
		// Nothing was tried: say why, so an IPv6 address refused for
		// an IPv4-only tunnel does not read like a broken tunnel.
		if len(tried) == 0 {
			return nil, "block", errKill
		}
		return nil, "block", fmt.Errorf("%w (%s)", errKill, strings.Join(tried, "; "))
	}
	return nil, "block", errors.New(strings.Join(tried, "; "))
}

// dialLast opens a connection that goes out directly, if none of r.perhaps
// carries it.
func (e *Engine) dialLast(ctx context.Context, r route, network string, dst netip.AddrPort) (net.Conn, string, error) {
	var held error
	for _, w := range r.perhaps {
		c, via, err := e.dialUsual(ctx, w, network, dst)
		if err == nil {
			return c, via, nil
		}
		if ctx.Err() != nil {
			return nil, "block", err
		}
		if w.hold {
			held = err
		}
	}
	if held != nil {
		return nil, "block", held
	}
	c, err := e.dialDirect(ctx, network, dst)
	return c, "direct", err
}

func (e *Engine) dialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, e.DialTimeout)
	defer cancel()
	c, err := e.plat.DialDirect(ctx, network, dst)
	if errors.Is(err, context.DeadlineExceeded) {
		err = fmt.Errorf("no answer within %v", e.DialTimeout)
	}
	return c, err
}

// TCP implements capture.Handler.
func (e *Engine) TCP(src, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	app, ok := e.who("tcp", src, dst)
	if !ok {
		reject()
		return
	}
	// Lookups over TCP are answered here as over UDP, whatever the
	// address (the virtual resolver's goes to a real one). Nothing else
	// lives at the virtual resolver's address.
	real, ok := e.resolver(dst)
	if dst.Port() == 53 && ok {
		in, err := accept()
		if err != nil {
			return
		}
		e.serveDNSTCP(app, real, in)
		return
	}
	if real != dst || !ok {
		reject()
		return
	}
	if dst.Addr().Unmap() == standIn {
		e.tcpUnnamed(app, dst, accept, reject)
		return
	}
	chain, shared := e.namesOf(app, "tcp", dst)
	e.tcp(app, chain, shared, dst, accept, reject)
}

// tcp carries a connection of app to dst, known by the names in chain, or,
// when shared, by those it says itself (see namesFor).
func (e *Engine) tcp(app config.App, chain []string, shared bool, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	e.carry(app, chain, shared, nil, "", dst, accept, reject)
}

// carry is tcp. own is not nil: Snake itself opens it in the name of app
// (again.go), and own gets where a redirect: rule leads it, before accept.
// into, with own: it is opened to that site instead (elsewhere.go).
func (e *Engine) carry(app config.App, chain []string, shared bool, own *mitm.Led, into string, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	var program net.Conn // as it was accepted
	answer := accept
	accept = func() (net.Conn, error) {
		c, err := answer()
		program = c
		return c, err
	}
	known := chain // not only by what the connection says
	sniffed := into == "" && e.sniffs(chain, shared, dst)
	if sniffed {
		var in net.Conn
		var ok bool
		if chain, in, ok = e.sniffTCP(app, chain, dst, accept, reject); !ok {
			return
		}
		if shared {
			known = chain // of a lookup, either way
		}
		accept, reject = func() (net.Conn, error) { return in, nil }, func() { in.Close() }
	}
	f := e.withReverse(decide.Flow{App: app, Names: chain, Dst: dst.Addr(), Network: "tcp", Port: dst.Port(), Into: into, Again: own != nil})
	if turnPort(dst.Port()) {
		e.awaitHome(context.Background()) // as in callAs
		f = e.callPolicy(f)
	}
	var name string
	if len(chain) > 0 {
		name = chain[0]
	}
	still := e.unchanged()
	stands := false
	some, all := false, false // what the proxy answers itself
	r, waited := e.planWaitIf(context.Background(), f, func(r *route) bool {
		some, all = false, false
		if dst.Port() == 443 && own == nil { // a request sent again is for the site
			some, all = e.fakes(app, e.opener(r.v), name)
		}
		stands = r.v.Redirect == "" && e.stands(app, chain, dst)
		return !all && !(stands && some) // no tunnel to wait for
	})
	rec := Record{Time: time.Now(), Network: "tcp", App: app, Dst: dst.String(), Verdict: r.v, Via: r.via, Elsewhere: r.elsewhere}
	if name != "" {
		rec.Name = name
	} else if len(f.Reverse) > 0 {
		rec.ReverseName = f.Reverse[0]
	}
	// blocked refuses the connection, by rec and r.
	blocked := func() {
		if r.lost != "" {
			rec.Error = fmt.Sprintf("the router does not offer its policy %q and the kill switch is on", r.lost)
		}
		if r.v.Pretend && own == nil { // the person is told
			in, err := accept()
			if errors.Is(err, capture.ErrAbandoned) {
				rec.Abandoned = true
				e.recordAbandoned(rec)
				return
			}
			e.record(rec)
			if err == nil {
				e.held.hold(in)
			}
			return
		}
		if sniffed && r.v.Rule == decide.RuleIPv6 {
			e.sniffed.failed(app, dst.Addr(), rec, nil)
		}
		reject()
		e.record(rec)
	}
	if r.via == "block" && (r.lost == "" || !all && !(stands && some)) { // an answer of Snake needs no router
		blocked()
		return
	}
	if into != "" {
		if r.v.Redirect != into { // no tunnel is for it any more
			rec.Error = errLed.Error()
			reject()
			e.record(rec)
			return
		}
		if v, no := e.blocksInto(f, nil, netip.Addr{}); no {
			rec.Verdict, rec.Via = v, "block"
			reject()
			e.record(rec)
			return
		}
	}
	opener := e.opener(r.v)
	if stands && !some {
		reject() // the line is gone
		return
	}
	if stands || all {
		in, done := e.fake(app, opener, known, dst, rec, !stands, accept)
		if done {
			return
		}
		if stands {
			in.Close()
			return
		}
		accept, reject = func() (net.Conn, error) { return in, nil }, func() { in.Close() }
		if !waited {
			r = e.planWait(f)
			opener, rec.Verdict, rec.Via, rec.Elsewhere = e.opener(r.v), r.v, r.via, r.elsewhere
			if r.via == "block" {
				blocked()
				return
			}
		}
	}
	// Open the outside connection first: if it fails the program gets
	// an immediate refusal instead of a connection that goes nowhere.
	to := dst // where it really goes
	out, via, direct, err := net.Conn(nil), "", false, error(nil)
	if r.v.Redirect != "" {
		out, via, direct, err = e.dialLed(context.Background(), f, &r, "tcp", &to)
		rec.Verdict = r.v
	} else {
		out, via, direct, err = e.dial(context.Background(), r, "tcp", dst)
	}
	rec.Via, rec.Straight, rec.Verdict = via, direct, r.taken(via)
	if err != nil && r.via == "block" {
		blocked() // where the redirect: rule leads
		return
	}
	if err != nil {
		rec.Error = err.Error()
		if sniffed {
			e.sniffed.failed(app, dst.Addr(), rec, err)
		}
		if some && !all { // what is asked may be answered without the site
			in, done := e.fake(app, opener, known, dst, rec, false, accept)
			if done {
				return
			}
			reject = func() { in.Close() }
		}
		reject()
		e.record(rec)
		return
	}
	// Asked again: a server may have been switched on while this dialled,
	// and its client answered.
	if app.Device != "" && (e.isClient(to.Addr()) || to != dst && e.isOwn(to.Addr())) {
		out.Close()
		reject()
		return
	}
	if own != nil && into == "" && r.v.Redirect != "" && len(chain) > 0 {
		own.Policy = e.opener(r.v)
		own.To, own.Ask = e.ledSite(f, r.v, chain[0])
	}
	in, err := accept()
	if err != nil {
		out.Close()
		if errors.Is(err, capture.ErrAbandoned) {
			rec.Abandoned = true
			e.recordAbandoned(rec)
			return
		}
		rec.Error = err.Error()
		e.record(rec)
		return
	}
	seq := e.record(rec)
	defer e.sessions.Opened(app.Device, chain, dst.Addr()).Close()
	defer e.calls.opened(app, rec.Verdict)()
	// The program's side is watched for what it sends, the outside for
	// a first answer.
	w := &answerWatch{e: e, seq: seq}
	defer w.stop()
	watch := func(out net.Conn) net.Conn { return &watched{Conn: out, onRead: w.answered} }
	in, out = &watched{Conn: in, onRead: w.asked}, watch(out)
	var ours atomic.Bool // Snake ended it
	inside, outside := in, out
	end := func() { ours.Store(true); inside.Close(); outside.Close() }
	o := &openFlow{f: f, v: r.v, said: r.said, lead: leadOf(dst, to), cut: func(decide.Verdict) {
		ours.Store(true)
		if c, ok := program.(interface{ Reset() error }); ok {
			c.Reset()
		}
		end()
	}}
	if own == nil {
		o.end = end
	}
	if f.Into != "" {
		o.into = e.intoOf(f, nil, o.lead)
	}
	defer e.ledOpen(still, o)()
	if own == nil && (dst.Port() == 80 || e.intercepts(app, opener, dst)) {
		var done bool
		redial := func(ctx context.Context) (net.Conn, error) {
			c, via, straight, err := e.dial(ctx, r, "tcp", to)
			e.change(seq, func(r *Record) { r.Via, r.Straight = via, straight })
			if err != nil {
				return nil, err
			}
			return watch(c), nil
		}
		if dst.Port() == 80 {
			in, out, done = e.interceptPlain(f, r, dst, in, out, seq, ours.Load, end)
		} else {
			in, out, done = e.intercept(f, r, known, dst, in, out, seq, ours.Load, redial)
		}
		if done {
			return
		}
	}
	relay(in, out, halfClosedIdle)
}

// answerWatch marks a connection's record NoAnswer when the program
// sent something and nothing came back for NoAnswerAfter.
type answerWatch struct {
	e   *Engine
	seq uint64

	mu     sync.Mutex
	timer  *time.Timer
	got    bool
	marked bool
}

// asked: the program sent its first bytes.
func (w *answerWatch) asked() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.got || w.timer != nil {
		return
	}
	w.timer = time.AfterFunc(NoAnswerAfter, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if !w.got {
			w.marked = true
			w.e.setNoAnswer(w.seq, true)
		}
	})
}

// answered: the first bytes came back.
func (w *answerWatch) answered() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.got = true
	if w.timer != nil {
		w.timer.Stop()
	}
	if w.marked {
		w.marked = false
		w.e.setNoAnswer(w.seq, false)
	}
}

// stop: the connection ended. A connection the program gave up on
// before NoAnswerAfter says nothing about the far side.
func (w *answerWatch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
	}
	w.got = true
}

// watched calls onRead once, when the first bytes are read from Conn.
type watched struct {
	net.Conn
	onRead func()
	once   sync.Once
}

func (c *watched) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.once.Do(c.onRead)
	}
	return n, err
}

// CloseWrite passes a half close on, as relay needs it.
func (c *watched) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

type closeWriter interface{ CloseWrite() error }

var (
	tcpBufPool = sync.Pool{New: func() any { b := make([]byte, tcpBuffer(runtime.GOOS)); return &b }}
	// smallBufPool is for connections that wait: most are idle most of the
	// time, and an iPhone gives the whole core about 50 MB.
	smallBufPool = sync.Pool{New: func() any { b := make([]byte, 4<<10); return &b }}
	udpBufPool   = sync.Pool{New: func() any { b := make([]byte, udpMax); return &b }}
)

// tcpBuffer is the size of the buffers for much data. An iPhone's are small:
// a program that stops reading (a paused video) keeps one waiting.
func tcpBuffer(goos string) int {
	if goos == "ios" {
		return 32 << 10
	}
	return 128 << 10
}

// halfClosedIdle is how long a connection of which one direction ended may
// stay without data in the other one.
const halfClosedIdle = 2 * time.Minute

// relay copies both ways until both directions end, passing half-closes
// on. Once one ended, it waits for the other no longer than idle without
// data.
func relay(a, b net.Conn, idle time.Duration) {
	done := make(chan struct{}, 2)
	var toA, toB progress
	cp := func(dst, src net.Conn, p *progress) {
		copyStream(dst, src, p)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	base := time.Now()
	toA.base, toB.base = base, base
	go cp(a, b, &toA)
	go cp(b, a, &toB)
	<-done
	// One direction ended. The other may go on as long as it brings
	// something (a program can end its side and then receive a long
	// download), but a silent peer cannot hold the pair open for ever.
	half := time.Now()
	for left := idle; left > 0; left = idle - min(time.Since(half), toA.quiet(), toB.quiet()) {
		t := time.NewTimer(left)
		select {
		case <-done:
			t.Stop()
			left = 0
		case <-t.C:
			continue
		}
		break
	}
	a.Close()
	b.Close()
}

// progress is what one direction of a connection does.
type progress struct {
	base    time.Time    // before it began
	last    atomic.Int64 // the time since base of its last data
	writing atomic.Bool  // it has data that the other side has not taken yet
}

// quiet is how long the direction has had no data.
func (p *progress) quiet() time.Duration {
	if p.writing.Load() {
		return 0
	}
	return time.Since(p.base) - time.Duration(p.last.Load())
}

// largeFor is how long a connection keeps its large buffer without much data.
const largeFor = 2 * time.Second

// copyStream copies src to dst until one of them ends or fails. It waits
// with a small buffer. When that is filled it takes a large one, and gives it
// back once little or nothing came for a while.
func copyStream(dst io.Writer, src net.Conn, p *progress) {
	small := smallBufPool.Get().(*[]byte)
	defer smallBufPool.Put(small)
	var large *[]byte
	defer func() {
		if large != nil {
			tcpBufPool.Put(large)
		}
	}()
	var much time.Time // when it last brought more than fits the small one
	for {
		b := *small
		if large != nil {
			b = *large
		}
		n, err := src.Read(b)
		if n > 0 {
			p.writing.Store(true)
			_, werr := dst.Write(b[:n])
			p.last.Store(int64(time.Since(p.base)))
			p.writing.Store(false)
			if werr != nil {
				return
			}
		}
		if err != nil {
			var late net.Error
			if large == nil || !errors.As(err, &late) || !late.Timeout() {
				return
			}
			tcpBufPool.Put(large)
			large, much = nil, time.Time{}
			src.SetReadDeadline(time.Time{})
			continue
		}
		if n < len(*small) {
			continue // the deadline stays: a little now and then needs no large one
		}
		if large == nil {
			large = tcpBufPool.Get().(*[]byte)
		}
		if now := time.Now(); now.Sub(much) > largeFor/2 {
			src.SetReadDeadline(now.Add(largeFor))
			much = now
		}
	}
}

// UDP implements capture.Handler.
func (e *Engine) UDP(src, dst netip.AddrPort, in net.Conn) {
	defer in.Close()
	if dst.Port() == 53 {
		// Where the system is given a resolver address inside the
		// virtual interface (Windows), the lookup goes to a resolver
		// of the real network.
		if m, ok := e.plat.(interface {
			RealResolver(netip.AddrPort) netip.AddrPort
		}); ok {
			dst = m.RealResolver(dst)
		}
		e.serveDNS(src, dst, in)
		return
	}
	app, ok := e.who("udp", src, dst)
	if !ok {
		return
	}
	k := quicFlow{sniffKey(app), src, dst}
	by, cut := e.open.refuses(k)
	if cut && by == nil {
		return
	}
	chain, shared := e.namesOf(app, "udp", dst)
	if cut {
		rec := Record{Time: time.Now(), Network: "udp", App: app, Dst: dst.String(), Verdict: *by, Via: "block"}
		if len(chain) > 0 {
			rec.Name = chain[0]
		}
		e.record(rec)
		return
	}
	known := chain
	if e.sniffs(chain, shared, dst) {
		var ended func()
		chain, in, ended = e.sniffUDP(app, chain, src, dst, in)
		if shared {
			known = chain // of a lookup, either way
		}
		defer ended()
	}
	f := decide.Flow{App: app, Names: chain, Dst: dst.Addr(), Network: "udp", Port: dst.Port()}
	var over func()
	f, in, over = e.callAs(f, src, in)
	defer over()
	still := e.unchanged()
	r := e.planWait(f)
	rec := Record{Time: time.Now(), Network: "udp", App: app, Dst: dst.String(), Verdict: r.v, Via: r.via, Elsewhere: r.elsewhere}
	if len(chain) > 0 {
		rec.Name = chain[0]
	} else if len(f.Reverse) > 0 {
		rec.ReverseName = f.Reverse[0]
	}
	if r.via != "block" && dst.Addr().Unmap() == standIn {
		// Without an answer to QUIC the browser takes TCP.
		rec.Via = "block"
		e.record(rec)
		if dst.Port() == 443 {
			e.discard(in)
		}
		return
	}
	if r.via == "block" {
		if rec.Name == "" && rec.ReverseName == "" {
			// A call that goes on (goesOn) is judged without it.
			if known := e.ReverseNames(dst.Addr()); len(known) > 0 {
				rec.ReverseName = known[0]
			}
		}
		e.record(rec)
		return
	}
	if e.intercepts(app, e.opener(r.v), dst) {
		var no bool
		if in, no = e.refusesQUIC(app, e.opener(r.v), known, dst, in); no {
			rec.Via, rec.NoQUIC = "block", true
			e.record(rec)
			e.discard(in)
			return
		}
	}
	to := dst // where it really goes
	out, via, direct, err := net.Conn(nil), "", false, error(nil)
	if r.v.Redirect != "" {
		out, via, direct, err = e.dialLed(context.Background(), f, &r, "udp", &to)
		rec.Verdict = r.v
	} else {
		out, via, direct, err = e.dial(context.Background(), r, "udp", dst)
	}
	rec.Via, rec.Straight, rec.Verdict = via, direct, r.taken(via)
	if err != nil {
		if r.via != "block" { // else the rules refuse where the redirect: rule leads
			rec.Error = err.Error()
		}
		e.record(rec)
		return
	}
	defer out.Close()
	if app.Device != "" {
		// Asked for each datagram: nothing shows that the far side of a
		// flow has become another server's client.
		if e.isClient(to.Addr()) || to != dst && e.isOwn(to.Addr()) {
			return
		}
		in = &deviceFlow{in, e, to.Addr()}
	}
	e.record(rec)
	defer e.sessions.Opened(app.Device, chain, dst.Addr()).Close()
	defer e.calls.opened(app, rec.Verdict)()
	end := func() { in.Close(); out.Close() }
	defer e.ledOpen(still, &openFlow{f: f, v: r.v, said: r.said, lead: leadOf(dst, to), end: end, cut: func(by decide.Verdict) {
		e.open.refuse(k, by)
		end()
	}})()
	e.relayUDP(in, out)
}

// deviceFlow is the device's side of its UDP flow with dst. It ends when
// dst becomes a VPN server's client (SetClients).
type deviceFlow struct {
	net.Conn
	e   *Engine
	dst netip.Addr
}

func (c *deviceFlow) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == nil && c.e.isClient(c.dst) {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *deviceFlow) Write(p []byte) (int, error) {
	if c.e.isClient(c.dst) {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

// relayUDP passes datagrams both ways until both directions are idle.
// Per-datagram errors (such as a packet exceeding the tunnel's MTU or a
// brief buffer exhaustion) drop that datagram rather than tearing down
// the whole UDP session and changing its source port.
func (e *Engine) relayUDP(in, out net.Conn) {
	// lastActive holds the time since base of the last datagram. Both
	// are measured on the monotonic clock (time.Now carries a monotonic
	// reading, time.Unix does not), so a wall clock step from NTP or a
	// manual change neither ends a live flow nor keeps an idle one.
	base := time.Now()
	var lastActive atomic.Int64
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		var bp *[]byte // from the pool
		large := func() []byte {
			bp = udpBufPool.Get().(*[]byte)
			return *bp
		}
		defer func() {
			if bp != nil {
				udpBufPool.Put(bp)
			}
		}()
		var buf []byte
		if e.udpBuffer < udpMax {
			buf = make([]byte, e.udpBuffer)
		} else {
			buf = large()
		}
		for {
			src.SetReadDeadline(time.Now().Add(e.UDPIdle))
			n, err := src.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if time.Since(base)-time.Duration(lastActive.Load()) < e.UDPIdle {
						continue
					}
				}
				break
			}
			lastActive.Store(int64(time.Since(base)))
			if n == len(buf) && bp == nil {
				buf = large() // it was cut
				continue
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				if isDatagramWriteErr(err) {
					continue
				}
				break
			}
		}
		done <- struct{}{}
	}
	go cp(out, in)
	go cp(in, out)
	<-done
	in.Close()
	out.Close()
	<-done
}

// isDatagramWriteErr reports whether err is a per-datagram write error
// (oversized packet for the path MTU, or momentary buffer pressure) that
// should drop only that datagram rather than closing the UDP session.
func isDatagramWriteErr(err error) bool {
	if errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) {
		return true
	}
	for _, target := range platformDatagramErrs {
		if errors.Is(err, target) {
			return true
		}
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "message too long") || strings.Contains(s, "no buffer space")
}

// serveDNS answers the lookups of one UDP conversation with a resolver.
// The query goes where the policy for the asked name says (through the
// tunnel for a tunnelled name, so the resolver sees the tunnel's
// address and answers for its region), and the answer's addresses are
// remembered under the name.
func (e *Engine) serveDNS(src, dst netip.AddrPort, in net.Conn) {
	app, ok := e.who("udp", src, dst)
	if !ok {
		return
	}
	// Programs ask each question from a port of its own, and each stays
	// here until UDPIdle: no more memory than a question needs.
	bp := smallBufPool.Get().(*[]byte)
	defer smallBufPool.Put(bp)
	buf := *bp
	for {
		in.SetReadDeadline(time.Now().Add(e.UDPIdle))
		n, err := in.Read(buf)
		if err != nil {
			return
		}
		if n == len(buf) {
			continue // cut, and no question
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			// Looked up per query: the real resolvers change with
			// the network.
			server, ok := e.resolver(dst)
			if !ok {
				return
			}
			if resp := e.resolve(app, server, "udp", q); resp != nil {
				in.Write(securedns.FitDatagram(resp, q))
			}
		}()
	}
}

// serveDNSTCP answers lookups over TCP (two-byte length before each
// message, RFC 1035 4.2.2) the same way as over UDP, so a program
// cannot get past the device's own answers by asking over TCP.
func (e *Engine) serveDNSTCP(app config.App, server netip.AddrPort, in net.Conn) {
	defer in.Close()
	for {
		in.SetReadDeadline(time.Now().Add(e.UDPIdle))
		var n [2]byte
		if _, err := io.ReadFull(in, n[:]); err != nil {
			return
		}
		q := make([]byte, int(n[0])<<8|int(n[1]))
		if _, err := io.ReadFull(in, q); err != nil {
			return
		}
		resp := e.resolve(app, server, "tcp", q)
		if resp == nil {
			return
		}
		if _, err := in.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...)); err != nil {
			return
		}
	}
}

// resolve answers one lookup. network is how the program asked ("udp"
// or "tcp"); the query goes on the same way, so a long answer that does
// not fit a datagram still arrives whole over TCP.
func (e *Engine) resolve(app config.App, server netip.AddrPort, network string, q []byte) []byte {
	return e.resolveIn(context.Background(), app, server, network, q)
}

func (e *Engine) resolveIn(ctx context.Context, app config.App, server netip.AddrPort, network string, q []byte) []byte {
	if typ, ok := standType(q); ok {
		ctx = context.WithValue(ctx, standing{}, typ)
	}
	resp, rec := e.answer(ctx, app, server, network, q)
	return e.openable(app, rec, e.standFor(app, q, resp, rec))
}

// answer is resolve, with the record it left. It asks nobody any more
// once ctx has ended.
func (e *Engine) answer(ctx context.Context, app config.App, server netip.AddrPort, network string, q []byte) ([]byte, Record) {
	e.dns.Add(1)
	return e.answerIn(ctx, time.Now(), app, server, network, q, nil, 2)
}

// noSuchName reports whether the lookup of name by app is answered "no such
// name" here, and by whose word.
func (e *Engine) noSuchName(app config.App, name string) (v decide.Verdict, no bool) {
	look := func(f decide.Flow) {
		e.mu.RLock()
		defer e.mu.RUnlock()
		f.At, f.Unplaced, f.Sessions = e.at, e.unplaced(), e.sessions
		paused := e.pause.Active(time.Now())
		v, no = decide.Verdict{}, false
		if !paused {
			v, no = e.dec.NoSuchName(f)
		}
		if !no && (!paused || e.pause.KeepKill) {
			f.KillOnly = paused
			v, no = e.dec.RefusesLookup(f)
		}
	}
	f := decide.Flow{App: app, Names: []string{name}, Lookup: true}
	f.Extensions = e.answers(f, look)
	look(f)
	return v, no
}

// answerIn is answer, which begins anew up to tries times when what it goes
// by changes before the lookup goes out directly. led: q asks for where a
// redirect: rule leads that flow, and goes the way of the rule's policy.
func (e *Engine) answerIn(ctx context.Context, start time.Time, app config.App, server netip.AddrPort, network string, q []byte, led *ledFlow, tries int) ([]byte, Record) {
	// For each lookup, as the conversation may be older than the client.
	if app.Device != "" && e.isClient(server.Addr()) {
		return nil, Record{}
	}
	name, ok := question(q)
	if ok {
		if v, no := e.noSuchName(app, name); no {
			if resp, err := nxdomain(q); err == nil {
				rec := Record{Time: time.Now(), Network: network, App: app, Dst: server.String(), Name: name,
					Verdict: v, Via: "block", Lookup: true}
				e.record(rec)
				return resp, rec
			}
		}
	}
	var r route
	var alias []string // the known CNAME chain that chose r, if one did
	switch {
	case led != nil:
		if r, ok = e.planLed(ctx, led.Flow, led.to); !ok {
			return nil, Record{}
		}
	case ok:
		r, alias = e.planLookup(ctx, app, server, name)
		if r.v.Redirect != "" {
			if resp, rec, done := e.answerLed(ctx, start, app, server, network, q, name, r); done {
				return resp, rec
			}
		}
	default:
		r = route{via: "direct", still: e.unchanged()}
	}
	still := r.still
	// A blocked name still resolves, as on the router: the connection
	// is what gets refused. (One whose other traffic goes through a tunnel
	// is not blocked here: decide sends its lookup there.)
	// At home the router resolves, by its own rules.
	// The policy stays on the record either way, so the list says which
	// policy the lookup belongs to.
	blocked := r.via == "block"
	if blocked || r.router != nil {
		r = route{v: r.v, via: "direct", perhaps: r.perhaps}
	}
	// A lookup no policy took goes through the chosen tunnel. In
	// connected mode only away from saved routers (at one, the router
	// resolves by its own rules).
	// A blocked app's lookups count as taken by no policy here.
	if ok && (!r.v.Matched || blocked) && r.via == "direct" {
		e.mu.RLock()
		id := e.dec.OtherDNS(e.at)
		t, up := e.tunnels[id]
		paused := e.pause.Active(time.Now())
		waiting := e.waitingLocked(id, time.Now())
		e.mu.RUnlock()
		if id != "" && !paused {
			switch {
			case up:
				// Directly only when the tunnel failed to answer, not
				// while it is on its way.
				r.tuns, r.thenDirect, r.hold = []namedTunnel{{id: id, t: t}}, !waiting, waiting
				if waiting {
					r.via = ""
				}
			case waiting:
				r.via, r.held, r.hold = "", []string{id}, true
			}
		}
	}
	// The lookup of a blocked name that its policy's tunnel cannot look up:
	// through the chosen tunnel before directly. Not when the tunnel is
	// there and the policy wants its lookups encrypted.
	if ok && r.v.Blocked && !r.v.KillSwitch && (len(r.tuns) == 0 || r.v.Encrypted.Over == "") {
		e.mu.RLock()
		id := e.dec.OtherDNS(e.at)
		t, up := e.tunnels[id]
		waiting := e.waitingLocked(id, time.Now())
		e.mu.RUnlock()
		if up && !slices.ContainsFunc(r.tuns, func(nt namedTunnel) bool { return nt.id == id }) {
			r.tuns = append(r.tuns, namedTunnel{id: id, t: t, other: true})
		}
		if id != "" && waiting {
			r.thenDirect, r.hold = false, true
		}
	}
	if r.open() {
		for _, w := range r.perhaps { // before directly
			for _, nt := range w.tuns {
				if !slices.ContainsFunc(r.tuns, func(have namedTunnel) bool { return have.id == nt.id }) {
					nt.as = &w.v
					r.tuns = append(r.tuns, nt)
				}
			}
			if w.hold {
				r.via, r.thenDirect, r.hold = "", false, true
			}
		}
	}
	var resp []byte
	via, asked := "", netip.AddrPort{}
	var silent []string // tunnels that were asked and did not answer
	// failed is why the policy's encrypted DNS server was not asked,
	// though it has a tunnel that works.
	var failed error
	secure := r.v.Encrypted.Over != ""
	for _, nt := range r.tuns {
		if ctx.Err() != nil {
			break
		}
		v := r.v
		if nt.other {
			v = decide.Verdict{}
		} else if nt.as != nil {
			v = *nt.as
		}
		secure := v.Encrypted.Over != ""
		target, _ := tunnelResolver(nt.t, v, server)
		if !target.IsValid() || !nt.t.Has(target.Addr()) {
			if secure && failed == nil {
				failed, via = errNoWay, nt.id
			}
			continue
		}
		asked = target
		if secure {
			var err error
			if resp, err = e.secure.client(nt.t, v.Encrypted).Exchange(ctx, q); err != nil {
				failed, via = err, nt.id
				if securedns.Works(err) {
					e.noteUse(nt.id, nil)
					continue
				}
			}
		} else {
			resp = e.exchange(ctx, still, network, q, func(ctx context.Context) (net.Conn, error) {
				return nt.t.DialContext(ctx, network, target.String())
			})
		}
		if resp != nil {
			e.noteUse(nt.id, nil)
			via, failed = nt.id, nil
			break
		}
		e.noteUse(nt.id, context.DeadlineExceeded)
		silent = append(silent, nt.id)
	}
	if app.Device != "" && e.isClient(server.Addr()) {
		return nil, Record{} // since the check above
	}
	// Not unencrypted while a tunnel is up: else whoever stops the
	// encrypted lookups behind its exit gets to read them, and nobody
	// notices. One that died is found by the checks (SetHealth), which a
	// failed lookup hastens.
	if failed != nil && e.allDead(r.tuns) {
		failed, via = nil, ""
	}
	direct := resp == nil && (r.via == "direct" || r.thenDirect) && failed == nil && ctx.Err() == nil && server.IsValid()
	if direct && len(r.tuns) > 0 && !still() {
		// The tunnel took its time, and a kill switch may be on by now, or
		// the tunnel on its way: from the start, by the rules of now.
		if tries > 0 {
			return e.answerIn(ctx, start, app, server, network, q, led, tries-1)
		}
		direct = false
	}
	if direct {
		asked = server
		resp = e.exchange(ctx, still, network, q, func(ctx context.Context) (net.Conn, error) {
			return e.plat.DialDirect(ctx, network, server)
		})
		via = "direct"
	}
	known := e.names
	if app.Device != "" {
		known = e.deviceNames(app.Device)
	}
	// Not while a tunnel is on its way: it is not its resolver's fault then.
	if alias != nil && resp != nil && !r.hold && asksAddress(q) {
		for _, id := range silent {
			e.mu.RLock()
			waiting := e.waitingLocked(id, time.Now()) // since it was asked
			e.mu.RUnlock()
			if !waiting {
				known.avoidTunnel(alias, id, silentLife)
			}
		}
	}
	// The name itself has no rule, so where the policy allows it, a name
	// the tunnel's resolver cannot find (one only the network's own
	// resolver knows) is asked directly, as it was before its alias was
	// known. (Some resolvers cannot answer newer types: programs do
	// without those.) Not where the policy wants its lookups encrypted, nor
	// where an extension that failed may have wanted it in a tunnel.
	if alias != nil && !slices.ContainsFunc(r.perhaps, func(w route) bool { return len(w.tuns) > 0 }) && resp != nil && via != "direct" && r.thenDirect && !secure && still() {
		if unknown, failed := unknownName(resp); unknown || failed && asksAddress(q) {
			if d := e.exchange(ctx, still, network, q, func(ctx context.Context) (net.Conn, error) {
				return e.plat.DialDirect(ctx, network, server)
			}); d != nil {
				if no, bad := unknownName(d); !no && !bad {
					long := silentLife
					if unknown {
						long = unknownLife
					}
					known.avoidTunnel(alias, via, long)
					resp, via, asked = d, "direct", server
				}
			}
		}
	}
	rec := Record{Time: start, Network: network, App: app, Dst: server.String(), Name: name,
		Verdict: r.v, Via: via, Lookup: true, Resolver: asked}
	if !server.IsValid() {
		rec.Dst = ""
	}
	if resp == nil {
		rec.Error = "no answer"
		if via == "" {
			rec.Via = r.via
			rec.Error = errNobody
			if r.via == "direct" && len(r.tuns) > 0 {
				// Asked through the tunnel of the other lookups, and not
				// allowed out directly any more.
				rec.Via, rec.Error = r.tuns[0].id, "no answer"
			}
		}
		if failed != nil {
			rec.Error = secureError(failed)
		}
		e.recordLookup(rec)
		return nil, rec
	}
	a, ok := parseAnswer(resp)
	if led != nil {
		// The program did not ask for this name: nothing is learned.
		for _, addr := range a.addrs {
			rec.Answers = append(rec.Answers, addr.String())
		}
		e.recordLookup(rec)
		return resp, rec
	}
	switch {
	case alias == nil || via == "direct":
		// The chain is for lookups no policy takes by name. One of
		// another app that a policy took may have been asked elsewhere,
		// where the name leads elsewhere.
		if !r.v.Matched || alias != nil {
			known.learnAlias(a)
		}
	case e.sameWay(app, a.chain, r):
		known.renewAlias(alias)
	case ok:
		// Many names lead elsewhere by where they are asked from. The
		// tunnel's answer does not undo what sent the lookup there: else
		// every second lookup would go out directly, and connections to
		// the tunnel's addresses too.
		a.chain = append(slices.Clone(a.chain), alias[1:]...)
	}
	if ok {
		e.learn(ctx, app, known, server, a, &rec)
	}
	e.recordLookup(rec)
	return resp, rec
}

// errNobody: no way to a resolver that the policy allows.
const errNobody = "no tunnel could ask"

// ownAsk marks the context of a lookup that Snake does itself, for a connection that is
// open or for nobody: no app asks.
type ownAsk struct{}

func asOwn(ctx context.Context) context.Context { return context.WithValue(ctx, ownAsk{}, true) }

// learn keeps what the answer to a lookup of app says.
func (e *Engine) learn(ctx context.Context, app config.App, known *names, server netip.AddrPort, a answer, rec *Record) {
	if app.Device == "" && len(a.addrs) > 0 {
		known.askedAt(a.chain[0], server)
	}
	for _, addr := range a.addrs {
		known.keep(addr, a.chain, a.ttl, a.ledTo)
		rec.Answers = append(rec.Answers, addr.String())
	}
	e.mu.RLock()
	dec, at, looking, pause := e.dec, e.at, e.unplaced(), e.pause
	e.mu.RUnlock()
	if paused := pause.Active(time.Now()); !paused || pause.KeepKill {
		dec.Looked(e.sessions, app, at, looking, a.chain, a.addrs, paused, ctx.Value(ownAsk{}) != nil)
		e.Moved()
	}
}

// tunnelResolver is the resolver to ask through a tunnel: the policy's,
// else the tunnel's own, else (named false) the one the program asked.
func tunnelResolver(t Tunnel, v decide.Verdict, asked netip.AddrPort) (_ netip.AddrPort, named bool) {
	if v.Encrypted.Over != "" {
		return v.Encrypted.AddrPort(), true
	}
	if a, err := netip.ParseAddr(v.DNSServer); err == nil {
		return netip.AddrPortFrom(a, 53), true
	}
	if d := t.DNS(); len(d) > 0 {
		return netip.AddrPortFrom(d[0], 53), true
	}
	return asked, false
}

// neverUp reports whether t had no session yet and says so (snakey): it
// does not know its addresses and resolvers.
func neverUp(t Tunnel) bool {
	n, ok := t.(interface{ NeverUp() bool })
	return ok && n.NeverUp()
}

// planLookup plans the lookup of name. What the name is an alias (CNAME)
// of is only known once it was asked: the first lookup goes by the name
// alone. After that, a name no policy takes whose alias a policy sends
// through a tunnel is asked there too, as its connections go there.
//
// The alias never takes a lookup out of a tunnel: only a tunnel is taken
// from it, and where OtherDNS already asks through one, only a policy
// with a kill switch, which does not fall back to asking directly.
//
// A tunnel is left out when it has no resolver of its own and the asked
// one is on the local network, which is not there, or not carried by it,
// and, unless the policy has a
// kill switch, when it could not look the name up lately. With none left
// the name goes as if its alias were not known. (Whether a tunnel that is
// still starting has a resolver is not known: the lookup waits for it.)
//
// alias is the chain when it chose the route.
func (e *Engine) planLookup(ctx context.Context, app config.App, server netip.AddrPort, name string) (_ route, alias []string) {
	r, _ := e.planWaitIf(ctx, decide.Flow{App: app, Names: []string{name}, Lookup: true}, func(r *route) bool {
		if len(r.tuns) > 0 || len(r.held) == 0 {
			return true
		}
		if ctx.Value(standing{}) == nil {
			return true
		}
		_, all := e.fakes(app, e.opener(r.v), name)
		return !all // standFor answers meanwhile
	})
	if r.v.Matched {
		return r, nil
	}
	known := e.aliasOf(app, name)
	chain := known.chain
	if chain == nil {
		return r, nil
	}
	f := decide.Flow{App: app, Names: chain, Lookup: true}
	e.mu.RLock()
	id := e.dec.OtherDNS(e.at)
	_, up := e.tunnels[id]
	other := id != "" && (up || e.waitingLocked(id, time.Now()))
	e.mu.RUnlock()
	use := func(r *route) bool {
		if r.v.Action != config.ActionTunnel || !r.v.KillSwitch && other {
			return false
		}
		avoid := func(id string) bool { return !r.v.KillSwitch && time.Now().Before(known.avoid[id]) }
		had := len(r.tuns) + len(r.held)
		r.held = slices.DeleteFunc(r.held, avoid)
		r.tuns = slices.DeleteFunc(r.tuns, func(nt namedTunnel) bool {
			to, named := tunnelResolver(nt.t, r.v, server)
			return !named && !neverUp(nt.t) && (config.LocalNetwork(to.Addr()) || !nt.t.Has(to.Addr())) || avoid(nt.id)
		})
		return had == 0 || len(r.tuns)+len(r.held) > 0
	}
	a, ok := e.planWaitIf(ctx, f, use)
	if !r.still() {
		// That may have waited, and the rules may take the name by now.
		r, _ = e.planWaitIf(ctx, decide.Flow{App: app, Names: []string{name}, Lookup: true}, func(*route) bool { return true })
	}
	if ok && !r.v.Matched {
		return a, chain
	}
	return r, nil
}

// sameWay reports whether the policy of r also sends the names of chain
// through its tunnels.
func (e *Engine) sameWay(app config.App, chain []string, r route) bool {
	if len(chain) == 0 {
		return false
	}
	v := e.plan(decide.Flow{App: app, Names: chain, Lookup: true}).v
	return v.Action == config.ActionTunnel && v.Policy == r.v.Policy
}

// unchanged returns a function that reports whether everything that a way is
// chosen by (rules, tunnels, pause, network) is still as it is now.
func (e *Engine) unchanged() func() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ch, pause, homeBy, paused := e.setCh, e.pause, e.homeBy, e.pause.Active(time.Now())
	return func() bool {
		select {
		case <-ch:
			return false
		default:
		}
		e.mu.RLock()
		defer e.mu.RUnlock()
		return e.pause == pause && e.homeBy.Equal(homeBy) && pause.Active(time.Now()) == paused
	}
}

// exchange sends one query and waits for its answer. still (see unchanged)
// is from before the way was chosen: the query goes again only while it holds,
// as it may have another way since (a kill switch).
func (e *Engine) exchange(ctx context.Context, still func() bool, network string, q []byte, dial func(context.Context) (net.Conn, error)) []byte {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := dial(ctx)
	if err != nil {
		return nil
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if network == "tcp" {
		if _, err := c.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
			return nil
		}
		var n [2]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return nil
		}
		buf := make([]byte, int(n[0])<<8|int(n[1]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return nil
		}
		return buf
	}
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	began := time.Now()
	for _, until := range []time.Duration{time.Second, 3 * time.Second, 5 * time.Second} {
		// Again after a while: the question or its answer may be lost.
		if until == time.Second || still() {
			if _, err := c.Write(q); err != nil {
				return nil
			}
		}
		c.SetReadDeadline(began.Add(until))
		for {
			n, err := c.Read(buf)
			var late net.Error
			if errors.As(err, &late) && late.Timeout() {
				break
			}
			if err != nil {
				return nil
			}
			if answers(q, buf[:n]) {
				return append([]byte(nil), buf[:n]...)
			}
		}
	}
	return nil
}

// answers reports whether a is an answer to the query q: it has its id and
// its question. Some answers come without one.
func answers(q, a []byte) bool {
	const head = 12
	if len(q) < head || len(a) < head || a[0] != q[0] || a[1] != q[1] || a[2]&0x80 == 0 {
		return false
	}
	if q[4]|q[5] == 0 || a[4]|a[5] == 0 {
		return true
	}
	end := head
	for end < len(q) && q[end] != 0 && q[end] < 64 {
		end += 1 + int(q[end])
	}
	end++ // the root; type and class follow
	return end+4 <= len(q) && end+4 <= len(a) && sameLetters(q[head:end], a[head:end]) && bytes.Equal(q[end:end+4], a[end:end+4])
}

// sameLetters compares two names of the same length in any case of a to z.
func sameLetters(a, b []byte) bool {
	low := func(c byte) byte {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		return c
	}
	for i := range a {
		if low(a[i]) != low(b[i]) {
			return false
		}
	}
	return true
}
