package decide

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake/pkg/match"
)

// if:, route: and drop[...]: rules, the ones a router keeps sessions for:
//
//	if:COND;then:ACTION;else:ACTION;finally:ACTION
//
// They mean what they mean on a router (package match, and "Conditional
// rules" in the router's README): a name in the condition holds while
// the device has a live connection to a site of that name, and an action
// routes or blocks an address for the device until its session ends.
//
// A router decides when a name is looked up, all it can see. Here each
// new connection is seen with its names, so it decides too, by what is
// open at that moment. What only a lookup can mean stays with lookups:
// onlookup=1 counts from one and set=toggle flips at one.

// sessionTTL is how long a session lasts after its last connection
// unless its rule says so (ttl=): the router's session_ttl default.
const sessionTTL = 10 * time.Minute

// maxSessions bounds the sessions kept.
const maxSessions = 8192

// everyone is the device of a session shared with every device
// (share=global). A name of a device is never empty nor has a line end.
const everyone = "\n"

// Sessions is what is remembered between connections: the ones open now,
// for the conditions, and what the rules decided for each address. It
// outlives an Engine, which is replaced whenever the configuration
// changes. The zero Sessions is not usable: call NewSessions.
type Sessions struct {
	mu   sync.Mutex
	open map[*Conn]struct{}
	// opens counts the open connections by device and address, and for
	// everyone together.
	opens map[devAddr]int
	m     map[devAddr]map[int]session // by policy id
	n     int                         // sessions in m
	now   func() time.Time
	// OnChange, when set (before use), is called after the sessions that
	// never expire changed. It must return at once: a connection waits.
	OnChange func()
}

type devAddr struct {
	device string // "": this device; else a device of its server
	addr   netip.Addr
}

// Conn is an open connection.
type Conn struct {
	s     *Sessions
	key   devAddr
	names []string
}

// session is what a rule decided for an address.
type session struct {
	rule      string // the rule's text
	drop      bool
	permanent bool // ttl=-1
	onLookup  bool
	ttl       time.Duration
	at        time.Time // decided
	used      time.Time // the ttl counts from here
}

// NewSessions makes an empty Sessions.
func NewSessions() *Sessions {
	return &Sessions{open: map[*Conn]struct{}{}, opens: map[devAddr]int{}, m: map[devAddr]map[int]session{}, now: time.Now}
}

// Opened notes that the device (config.App.Device) has a connection to
// addr, known by names. Call Close on the result when it ends.
func (s *Sessions) Opened(device string, names []string, addr netip.Addr) *Conn {
	c := &Conn{s: s, key: devAddr{device, addr.Unmap()}, names: names}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, k := range []devAddr{c.key, {everyone, c.key.addr}} {
		// A session that ended does not come back with the connection.
		for id, x := range s.m[k] {
			if !s.alive(k, x, now) {
				s.del(k, id)
			}
		}
		s.opens[k]++
	}
	s.open[c] = struct{}{}
	return c
}

// Close notes that the connection ended: the time its address's sessions
// have left counts from now.
func (c *Conn) Close() {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.open[c]; !ok {
		return
	}
	delete(s.open, c)
	now := s.now()
	for _, k := range []devAddr{c.key, {everyone, c.key.addr}} {
		if s.opens[k]--; s.opens[k] <= 0 {
			delete(s.opens, k)
		}
		for id, x := range s.m[k] {
			// The connection is a use of a session that routes, not of
			// one that blocks.
			if !x.drop && !x.onLookup {
				x.used = now
				s.m[k][id] = x
			}
		}
	}
}

// holds evaluates a condition for a device. s.mu is held.
func (s *Sessions) holds(cond *match.Expr, device string) bool {
	return cond.Eval(func(a *match.Expr) bool {
		for c := range s.open {
			if c.key.device == device && slices.ContainsFunc(c.names, a.Atom.Match) {
				return true
			}
		}
		return false
	})
}

// get returns the live session of a policy for k. s.mu is held.
func (s *Sessions) get(k devAddr, policy int, now time.Time) (session, bool) {
	x, ok := s.m[k][policy]
	return x, ok && s.alive(k, x, now)
}

func (s *Sessions) alive(k devAddr, x session, now time.Time) bool {
	return x.permanent || now.Sub(x.used) < x.ttl || !x.drop && !x.onLookup && s.opens[k] > 0
}

func (s *Sessions) put(k devAddr, policy int, x session) {
	if s.n >= maxSessions {
		s.trim()
	}
	if s.m[k] == nil {
		s.m[k] = map[int]session{}
	}
	if _, ok := s.m[k][policy]; !ok {
		s.n++
	}
	s.m[k][policy] = x
}

func (s *Sessions) del(k devAddr, policy int) {
	if _, ok := s.m[k][policy]; !ok {
		return
	}
	s.n--
	delete(s.m[k], policy)
	if len(s.m[k]) == 0 {
		delete(s.m, k)
	}
}

// trim makes room: sessions that ended go, and when that is not enough
// the quarter unused for longest, the permanent ones last. s.mu is held.
func (s *Sessions) trim() {
	type entry struct {
		k  devAddr
		id int
		x  session
	}
	now := s.now()
	var all []entry
	for k, m := range s.m {
		for id, x := range m {
			all = append(all, entry{k, id, x})
		}
	}
	for _, e := range all {
		if !s.alive(e.k, e.x, now) {
			s.del(e.k, e.id)
		}
	}
	if s.n < maxSessions*3/4 {
		return
	}
	slices.SortFunc(all, func(a, b entry) int {
		if a.x.permanent != b.x.permanent {
			if b.x.permanent {
				return -1
			}
			return 1
		}
		return a.x.used.Compare(b.x.used)
	})
	for _, e := range all {
		if s.n < maxSessions*3/4 {
			return
		}
		s.del(e.k, e.id)
	}
}

// SavedSession is a session that never expires (ttl=-1), as it is kept
// over a restart.
type SavedSession struct {
	Policy int        `json:"policy"`
	Device string     `json:"device,omitempty"`
	Shared bool       `json:"shared,omitempty"` // share=global
	Addr   netip.Addr `json:"addr"`
	Rule   string     `json:"rule"`
	Drop   bool       `json:"drop,omitempty"`
	At     time.Time  `json:"at"`
}

// Permanent lists the sessions that never expire.
func (s *Sessions) Permanent() []SavedSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []SavedSession{}
	for k, m := range s.m {
		for id, x := range m {
			if !x.permanent {
				continue
			}
			v := SavedSession{Policy: id, Device: k.device, Addr: k.addr, Rule: x.rule, Drop: x.drop, At: x.at}
			if k.device == everyone {
				v.Device, v.Shared = "", true
			}
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b SavedSession) int { return a.At.Compare(b.At) })
	return out
}

// Load adds sessions Permanent listed before.
func (s *Sessions) Load(list []SavedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range list {
		if !v.Addr.IsValid() || v.Rule == "" {
			continue
		}
		k := devAddr{v.Device, v.Addr.Unmap()}
		if v.Shared {
			k.device = everyone
		}
		s.put(k, v.Policy, session{rule: v.Rule, drop: v.Drop, permanent: true, at: v.At, used: v.At})
	}
}

// ---- the rules ----

// when is what a flow's rules are asked for.
type when int

const (
	// whenAsked: only to know, nothing is remembered.
	whenAsked when = iota
	// whenOpened: a connection is being opened.
	whenOpened
	// whenLooked: a name was looked up and led to the address.
	whenLooked
)

// steps are the if:, route: and drop[...]: rules of a policy.
type steps struct {
	set   *match.Set // only its Steps
	rules map[string]bool
}

func newSteps(list []match.Step) steps {
	t := steps{set: &match.Set{Steps: list}, rules: map[string]bool{}}
	for _, st := range list {
		t.rules[st.Raw()] = true
	}
	return t
}

// matching lists the rules that have one of the names; drops says that a
// drop[...]: rule is one of them.
func (t *steps) matching(names []string) (list []match.Step, drops bool) {
	if len(t.set.Steps) == 0 || len(names) == 0 {
		return nil, false
	}
	list = t.set.StepsFor(names...)
	return list, slices.ContainsFunc(list, func(st match.Step) bool { return st.Drop != nil })
}

// decide says what the rules in list, those matching the flow's names,
// do with it, and which rule that was. They apply top to bottom, so the
// last one wins. For a flow without names, a session its address has from
// one of the policy's rules counts.
func (t *steps) decide(s *Sessions, policy int, f Flow, list []match.Step, why when) (string, found) {
	if len(t.set.Steps) == 0 || len(list) == 0 && (len(f.Names) > 0 || s == nil) {
		return "", foundNone
	}
	if s == nil {
		s = NewSessions()
		why = whenAsked
	}
	rule, what, changed := t.locked(s, policy, f, list, why)
	if changed && s.OnChange != nil {
		s.OnChange()
	}
	return rule, what
}

// action is a rule's action for a flow.
type action struct {
	rule string
	drop bool
	opts match.Opts
}

func (t *steps) locked(s *Sessions, policy int, f Flow, list []match.Step, why when) (_ string, _ found, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	device := f.App.Device
	addr := f.Dst.Unmap()

	// cur is the device's own session for the address and the shared one.
	keys := [2]devAddr{{device, addr}, {everyone, addr}}
	var old, cur [2]*session
	ours := func(rule string) bool {
		if len(f.Names) == 0 {
			return t.rules[rule]
		}
		// Of another site at the same address: not this flow's.
		return slices.ContainsFunc(list, func(st match.Step) bool { return st.Raw() == rule })
	}
	if addr.IsValid() {
		for i, k := range keys {
			if x, ok := s.get(k, policy, now); ok && ours(x.rule) {
				old[i] = &x
				c := x
				cur[i] = &c
			}
		}
	}

	var acts []action
	lookupOnly := false
	for _, st := range list {
		a := action{rule: st.Raw()}
		if st.Route != nil {
			cond := st.Route.If == nil || s.holds(st.Route.If, device)
			b := st.Route.Pick(cond, f.Names...)
			if b == nil {
				continue
			}
			a.drop, a.opts = b.Kind == match.ActDrop, b.Opts
		} else {
			a.drop, a.opts = true, st.Drop.Opts
		}
		if a.opts.OnLookup || a.opts.SetMode() == match.SetToggle {
			lookupOnly = true
		}
		acts = append(acts, a)
	}
	// A name asked for before it was looked up: what a lookup would do.
	looked := why == whenLooked || !addr.IsValid()
	if !looked && lookupOnly && (cur[0] != nil || cur[1] != nil) {
		acts = nil // the lookup said it
	}
	for _, a := range acts {
		if !looked && (a.opts.OnLookup || a.opts.SetMode() == match.SetToggle) {
			continue
		}
		for i := range cur {
			if i == 1 && !slices.Contains(a.opts.Share, match.ShareGlobal) {
				continue
			}
			cur[i] = a.apply(cur[i], now)
		}
	}

	// The later decision counts, the device's own when they are of the
	// same moment.
	win := cur[0]
	if win == nil || cur[1] != nil && cur[1].at.After(win.at) {
		win = cur[1]
	}
	if why != whenAsked && addr.IsValid() {
		if why == whenOpened && win != nil && !win.onLookup {
			win.used = now
		}
		for i, k := range keys {
			switch {
			case cur[i] != nil:
				s.put(k, policy, *cur[i])
			case old[i] != nil:
				s.del(k, policy)
			}
			if old[i] != nil && old[i].permanent != (cur[i] != nil && cur[i].permanent) || cur[i] != nil && cur[i].permanent && (old[i] == nil || old[i].drop != cur[i].drop) {
				changed = true
			}
		}
	}
	switch {
	case win == nil:
		return "", foundNone, changed
	case win.drop:
		return win.rule, foundDrop, changed
	}
	return win.rule, foundRoute, changed
}

// apply does the action to a session (nil: none) and returns what it
// becomes, as the router's AddSessions.
func (a action) apply(x *session, now time.Time) *session {
	same := x != nil && x.drop == a.drop
	mode := a.opts.SetMode()
	switch {
	case mode == match.SetOff || mode == match.SetToggle && same:
		// Ends one of its kind; one of the other kind is left alone.
		if same {
			return nil
		}
		return x
	case same && x.permanent:
		// A timed rule does not shorten a permanent session.
		x.rule, x.at = a.rule, now
		return x
	}
	ttl := a.opts.TTL
	if ttl == 0 {
		ttl = sessionTTL
	}
	return &session{rule: a.rule, drop: a.drop, permanent: a.opts.Permanent(), onLookup: a.opts.OnLookup, ttl: ttl, at: now, used: now}
}

// Looked applies the rules for a name a device looked up: names is the
// name and its CNAME chain, addrs what they led to, at the place as
// Flow.At. Which app asked does not matter: on most systems a service
// asks for all of them.
func (e *Engine) Looked(s *Sessions, device, at string, names []string, addrs []netip.Addr) {
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || len(p.steps.set.Steps) == 0 {
			continue
		}
		r := p.set.MatchAny(names...)
		list, drops := p.steps.matching(names)
		if len(list) == 0 || r.Excluded != "" || r.Drop || !drops && beforeSteps(r) {
			continue
		}
		for _, a := range addrs {
			if _, out := inNets(p.excl, a); !out {
				p.steps.decide(s, p.p.ID, Flow{App: config.App{Device: device}, Names: names, Dst: a}, list, whenLooked)
			}
		}
	}
}

// beforeSteps: the match is of a session: rule or of a name after if:,
// which come before the names of route: rules and of the parts of if:
// rules.
func beforeSteps(r match.Result) bool { return r.Session || len(r.Cond) > 0 }

// notes says which options the rules have that this device does not
// apply: share= with a device or group, type=pretend.
func (t *steps) notes() (share, pretend bool) {
	look := func(o match.Opts) {
		share = share || slices.ContainsFunc(o.Share, func(v string) bool { return !strings.EqualFold(v, match.ShareGlobal) })
		pretend = pretend || o.Type == match.TypePretend
	}
	for _, st := range t.set.Steps {
		if st.Drop != nil {
			look(st.Drop.Opts)
			continue
		}
		for _, b := range st.Route.Branches() {
			look(b.Opts)
		}
	}
	return share, pretend
}
