package decide

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/match"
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

// maxSessions bounds the sessions each device may cause, so that one
// device cannot push out another's.
const maxSessions = 4096

// everyone is the device of a session shared with every device
// (share=global). A name of a device never has a line end.
const everyone = "\n"

// Sessions is what is remembered between connections: the ones open now,
// for the conditions, and what the rules decided for each address. It
// outlives an Engine, which is replaced whenever the configuration
// changes. The zero Sessions is not usable: call NewSessions.
type Sessions struct {
	mu sync.Mutex
	// opens counts the open connections by device and address, and for
	// everyone together; names those of each device by the names they
	// are known by.
	opens map[devAddr]int
	names map[string]map[string]int
	m     map[devAddr]map[site]session
	count map[string]int // sessions in m by the device that caused them
	// dirty: a permanent session changed since OnChange was called.
	dirty bool
	now   func() time.Time
	// OnChange, when set (before use), is called after the sessions that
	// never expire changed. It must return at once: a connection waits.
	OnChange func()
}

type devAddr struct {
	device string // "": this device; else a device of its server
	addr   netip.Addr
}

// site is what an address has a session for: several sites can share
// one, and what is decided for one is not for the others.
type site struct {
	policy int
	name   string // as looked up
}

// Conn is an open connection.
type Conn struct {
	s     *Sessions
	key   devAddr
	names []string
	once  sync.Once
}

// session is what a rule decided for a site at an address.
type session struct {
	rule      string // the rule's text
	by        string // the device whose lookup or connection it was
	drop      bool
	dropType  string // its type=
	permanent bool   // ttl=-1
	onLookup  bool
	reverse   bool // by the address's reverse DNS name (Flow.Reverse)
	ttl       time.Duration
	at        time.Time // decided
	used      time.Time // the ttl counts from here
}

// NewSessions makes an empty Sessions.
func NewSessions() *Sessions {
	return &Sessions{opens: map[devAddr]int{}, names: map[string]map[string]int{}, m: map[devAddr]map[site]session{}, count: map[string]int{}, now: time.Now}
}

// Opened notes that the device (config.App.Device) has a connection to
// addr, known by names. Call Close on the result when it ends.
func (s *Sessions) Opened(device string, names []string, addr netip.Addr) *Conn {
	c := &Conn{s: s, key: devAddr{device, addr.Unmap()}, names: names}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, k := range c.keys() {
		// A session that ended does not come back with the connection.
		for id, x := range s.m[k] {
			if !s.alive(k, x, now) {
				s.del(k, id)
			}
		}
		s.opens[k]++
	}
	if s.names[device] == nil {
		s.names[device] = map[string]int{}
	}
	for _, n := range names {
		s.names[device][n]++
	}
	return c
}

func (c *Conn) keys() [2]devAddr { return [2]devAddr{c.key, {everyone, c.key.addr}} }

// Close notes that the connection ended: the time its address's sessions
// have left counts from now.
func (c *Conn) Close() { c.once.Do(c.close) }

func (c *Conn) close() {
	s := c.s
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, k := range c.keys() {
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
	open := s.names[c.key.device]
	for _, n := range c.names {
		if open[n]--; open[n] <= 0 {
			delete(open, n)
		}
	}
	if len(open) == 0 {
		delete(s.names, c.key.device)
	}
}

// holds evaluates a condition for a device. s.mu is held.
func (s *Sessions) holds(cond *match.Expr, device string) bool {
	return cond.Eval(func(a *match.Expr) bool {
		for n := range s.names[device] {
			if a.Atom.Match(n) {
				return true
			}
		}
		return false
	})
}

func (s *Sessions) alive(k devAddr, x session, now time.Time) bool {
	return x.permanent || now.Sub(x.used) < x.ttl || !x.drop && !x.onLookup && s.opens[k] > 0
}

// put keeps a session (x.by says whose). s.mu is held, as for the others.
func (s *Sessions) put(k devAddr, id site, x session) {
	old, had := s.m[k][id]
	if !had || old.by != x.by {
		if s.count[x.by] >= maxSessions {
			s.trim(x.by)
		}
		s.del(k, id)
		s.count[x.by]++
	}
	if x.permanent && (!had || !old.permanent || old.drop != x.drop || old.dropType != x.dropType || old.rule != x.rule || old.reverse != x.reverse) || had && old.permanent && !x.permanent {
		s.dirty = true
	}
	if s.m[k] == nil {
		s.m[k] = map[site]session{}
	}
	s.m[k][id] = x
}

func (s *Sessions) del(k devAddr, id site) {
	x, ok := s.m[k][id]
	if !ok {
		return
	}
	if s.count[x.by]--; s.count[x.by] <= 0 {
		delete(s.count, x.by)
	}
	s.dirty = s.dirty || x.permanent
	delete(s.m[k], id)
	if len(s.m[k]) == 0 {
		delete(s.m, k)
	}
}

// trim makes room for a device's sessions: those that ended go, and when
// that is not enough the quarter unused for longest, the permanent ones
// last.
func (s *Sessions) trim(by string) {
	type entry struct {
		k  devAddr
		id site
		x  session
	}
	now := s.now()
	var all []entry
	for k, m := range s.m {
		for id, x := range m {
			if x.by == by {
				all = append(all, entry{k, id, x})
			}
		}
	}
	for _, e := range all {
		if !s.alive(e.k, e.x, now) {
			s.del(e.k, e.id)
		}
	}
	const left = maxSessions * 3 / 4
	if s.count[by] < maxSessions {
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
		if s.count[by] <= left {
			return
		}
		s.del(e.k, e.id)
	}
}

// changed calls OnChange if a permanent session changed. s.mu is not held.
func (s *Sessions) changed() {
	s.mu.Lock()
	d := s.dirty
	s.dirty = false
	s.mu.Unlock()
	if d && s.OnChange != nil {
		s.OnChange()
	}
}

// SavedSession is a session that never expires (ttl=-1), as it is kept
// over a restart.
type SavedSession struct {
	Policy int        `json:"policy"`
	Device string     `json:"device,omitempty"`
	Shared bool       `json:"shared,omitempty"` // share=global, by Device
	Name   string     `json:"name"`
	Addr   netip.Addr `json:"addr"`
	Rule   string     `json:"rule"`
	Drop   bool       `json:"drop,omitempty"`
	Type   string     `json:"type,omitempty"` // of a drop, type=
	// Reverse: decided by the address's reverse DNS name.
	Reverse bool      `json:"reverse,omitempty"`
	At      time.Time `json:"at"`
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
			v := SavedSession{Policy: id.policy, Device: x.by, Shared: k.device == everyone, Name: id.name, Addr: k.addr, Rule: x.rule, Drop: x.drop, Type: x.dropType, Reverse: x.reverse, At: x.at}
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
		s.put(k, site{v.Policy, v.Name}, session{rule: v.Rule, by: v.Device, drop: v.Drop, dropType: v.Type, permanent: true, reverse: v.Reverse, at: v.At, used: v.At})
	}
	s.dirty = false
}

// Prune ends the sessions of rules that are no longer in the
// configuration: of removed policies, and of rules removed or changed.
// Those of policies that are switched off, or that the profile in use
// does not run, stay, and so do those of rules that are not used while
// their policy takes all traffic. Call it after a new configuration is in use.
func (s *Sessions) Prune(c *config.Config) {
	s.mu.Lock()
	rules := map[int]map[string]bool{} // by policy: the texts of its rules
	for _, m := range s.m {
		for id := range m {
			rules[id.policy] = nil
		}
	}
	s.mu.Unlock()
	if len(rules) == 0 {
		return
	}
	// Not under mu: connections would wait.
	for _, p := range c.Policies {
		if _, ok := rules[p.ID]; ok {
			rules[p.ID] = stepTexts(c, p)
		}
	}
	s.mu.Lock()
	for k, m := range s.m {
		for id, x := range m {
			if texts, ok := rules[id.policy]; ok && !texts[x.rule] {
				s.del(k, id)
			}
		}
	}
	s.mu.Unlock()
	s.changed()
}

// stepTexts are the texts of a policy's if:, route: and drop[...]:
// rules. Site rules for single apps cannot be of these kinds.
func stepTexts(c *config.Config, p config.Policy) map[string]bool {
	domains, _, _ := c.SavedRules(c.Effective(p))
	domains, _, _ = config.SplitAppSites(domains)
	return newDest("", domains, nil, nil, nil).steps.rules
}

// Check compiles all that New and Prune do of c and keeps nothing. A rule
// that makes them panic does so here, before c is saved or used.
func Check(c *config.Config, asn ASNPrefixes) {
	New(c, asn)
	for _, p := range c.Policies {
		// What New leaves out and Prune does not: policies that are off,
		// and the saved rules of those that take all traffic.
		if !c.MayRun(p) || c.Effective(p).AllTraffic {
			checkSteps(c, p)
		}
	}
}

var checkSteps = stepTexts // replaced in tests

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
	list  []match.Step
	rules map[string]bool // their texts
	// Lists of drop[...]: rules can be long: those of plain names are
	// found by the name and its parents, the rest is gone through.
	whole, sub map[string][]int
	slow       []slowStep
	reverse    bool // a rule has matchreversedns=1
}

// slowStep is an if: or route: rule (pat nil), or what of a drop[...]:
// rule is no plain name.
type slowStep struct {
	at  int
	pat *match.Pattern
}

func newSteps(list []match.Step) steps {
	t := steps{list: list, rules: map[string]bool{}, whole: map[string][]int{}, sub: map[string][]int{}}
	for i, st := range list {
		t.rules[st.Raw()] = true
		if st.Drop == nil {
			t.reverse = t.reverse || st.Route.ReverseDNS()
			t.slow = append(t.slow, slowStep{at: i})
			continue
		}
		for _, p := range st.Drop.Alternatives() {
			if p.Kind == match.Suffix || p.Kind == match.Exact {
				t.whole[p.Value] = append(t.whole[p.Value], i)
			}
			if p.Kind == match.Suffix || p.Kind == match.Subdomains {
				t.sub[p.Value] = append(t.sub[p.Value], i)
			}
			if p.Kind != match.Suffix && p.Kind != match.Exact && p.Kind != match.Subdomains {
				t.slow = append(t.slow, slowStep{i, &p})
			}
		}
	}
	return t
}

// matching lists the rules that have one of the names, in their order;
// drops says that a drop[...]: rule is one of them.
func (t *steps) matching(names []string) (list []match.Step, drops bool) {
	if len(t.list) == 0 || len(names) == 0 {
		return nil, false
	}
	var at []int
	a := match.NewAnswer(names)
	for _, n := range names {
		at = append(at, t.whole[n]...)
		for rest := n; ; {
			_, parent, ok := strings.Cut(rest, ".")
			if !ok {
				break
			}
			rest = parent
			at = append(at, t.sub[rest]...)
		}
		for _, s := range t.slow {
			if s.pat == nil && t.list[s.at].Match(n) || s.pat != nil && s.pat.MatchIn(n, a) {
				at = append(at, s.at)
			}
		}
	}
	slices.Sort(at)
	for _, i := range slices.Compact(at) {
		list = append(list, t.list[i])
		drops = drops || t.list[i].Drop != nil
	}
	return list, drops
}

// blockDNS: a rule has a drop action with blockdns=1.
func (t *steps) blockDNS() bool {
	return slices.ContainsFunc(t.list, func(st match.Step) bool { return st.Route != nil && st.Route.BlocksDNS() })
}

// refusesLookup is the rule with blockdns=1 that has the last word on the
// flow's name with the connections open now, if one does.
func (t *steps) refusesLookup(f Flow) (rule string, ok bool) {
	list, _ := t.matching(f.Names)
	if len(list) == 0 {
		return "", false
	}
	s := f.Sessions
	if s == nil {
		s = NewSessions()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range t.actions(s, f, list) {
		switch {
		case !a.drop:
			rule, ok = "", false
		case a.opts.BlockDNS:
			rule, ok = a.rule, true
		}
	}
	return rule, ok
}

// decide says what the rules in list, those matching the flow's names,
// do with it, and which rule that was. They apply top to bottom, so the
// last one wins. For a flow without names, a session its address has from
// one of the policy's rules counts.
func (t *steps) decide(s *Sessions, policy int, f Flow, list []match.Step) (rule string, what found, drop string) {
	if len(t.list) == 0 || len(list) == 0 && (len(f.Names) > 0 || s == nil) {
		return "", foundNone, ""
	}
	if f.Lookup {
		// The name of a route action is asked for where its connections
		// may go, whatever the condition says now (a router does the
		// same): a session can outlast the condition.
		for _, st := range list {
			if st.Route != nil && slices.ContainsFunc(st.Route.Branches(), func(b *match.Action) bool {
				return b.Kind == match.ActRoute && slices.ContainsFunc(f.Names, b.Match)
			}) {
				return st.Raw(), foundRoute, ""
			}
		}
		// Blocking is for connections. The policy's other rules say
		// where the name is asked for, not directly past its tunnel.
		return "", foundNone, ""
	}
	if s == nil {
		s = NewSessions()
		f.Opening = false
	}
	why := whenAsked
	if f.Opening {
		why = whenOpened
	}
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		rule, what, drop = t.locked(s, policy, f, t.actions(s, f, list), list, why)
	}()
	if f.Opening {
		s.changed()
	}
	return rule, what, drop
}

// action is a rule's action for a flow.
type action struct {
	rule    string
	drop    bool
	opts    match.Opts
	reverse bool // by a reverse DNS name
}

// actions are what the rules ask for with the connections open now.
// s.mu is held.
func (t *steps) actions(s *Sessions, f Flow, list []match.Step) (acts []action) {
	for _, st := range list {
		a := action{rule: st.Raw(), reverse: f.reverse}
		if st.Route != nil {
			cond := st.Route.If == nil || s.holds(st.Route.If, f.App.Device)
			pick := st.Route.Pick
			if f.reverse {
				pick = st.Route.PickReverse
			}
			b := pick(cond, f.Names...)
			if b == nil {
				continue
			}
			a.drop, a.opts = b.Kind == match.ActDrop, b.Opts
		} else {
			a.drop, a.opts = true, st.Drop.Opts
		}
		acts = append(acts, a)
	}
	return acts
}

func (a action) lookupOnly() bool { return a.opts.OnLookup || a.opts.SetMode() == match.SetToggle }

// locked is decide for one address. s.mu is held.
func (t *steps) locked(s *Sessions, policy int, f Flow, acts []action, list []match.Step, why when) (rule string, what found, drop string) {
	now := s.now()
	device := f.App.Device
	addr := f.Dst.Unmap()

	// cur is the device's own session for the site and the shared one.
	keys := [2]devAddr{{device, addr}, {everyone, addr}}
	var ids [2]site
	var had [2]bool
	var cur [2]*session
	if addr.IsValid() {
		for i, k := range keys {
			if len(f.Names) > 0 {
				ids[i] = site{policy, f.Names[0]}
				x, ok := s.m[k][ids[i]]
				had[i] = ok
				if ok && s.alive(k, x, now) && slices.ContainsFunc(list, func(st match.Step) bool { return st.Raw() == x.rule }) {
					cur[i] = &x
				}
				continue
			}
			// Which site is not known: the latest decision counts. Not
			// one shared by another device: that may ask any resolver
			// it likes, so its answers do not say what an address is.
			for id, x := range s.m[k] {
				if f.leftOut && x.reverse {
					continue
				}
				if id.policy == policy && t.rules[x.rule] && (x.by == "" || x.by == device) && s.alive(k, x, now) && (cur[i] == nil || x.at.After(cur[i].at)) {
					ids[i], cur[i], had[i] = id, &x, true
				}
			}
		}
	}

	// A name asked for before it was looked up: what a lookup would do.
	looked := why == whenLooked || !addr.IsValid()
	if !looked && (cur[0] != nil || cur[1] != nil) && slices.ContainsFunc(acts, action.lookupOnly) {
		acts = nil // the lookup said it
	}
	for _, a := range acts {
		if !looked && a.lookupOnly() {
			continue
		}
		for i := range cur {
			if i == 1 && !slices.Contains(a.opts.Share, match.ShareGlobal) {
				// The device's own session, shared before, ends or is
				// replaced for all.
				if x := cur[1]; x != nil && x.by == device && a.ends(x) {
					cur[1] = nil
				}
				continue
			}
			cur[i] = a.apply(cur[i], device, now)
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
				s.put(k, ids[i], *cur[i])
			case had[i]:
				s.del(k, ids[i])
			}
		}
	}
	switch {
	case win == nil:
		return "", foundNone, ""
	case win.drop:
		return win.rule, foundDrop, win.dropType
	}
	return win.rule, foundRoute, ""
}

// ends: the action switches the session off or decides otherwise.
func (a action) ends(x *session) bool {
	same, mode := x.drop == a.drop, a.opts.SetMode()
	off := mode == match.SetOff || mode == match.SetToggle && same
	return same == off
}

// apply does the action to a session (nil: none) and returns what it
// becomes, as the router's AddSessions.
func (a action) apply(x *session, by string, now time.Time) *session {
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
		x.rule, x.dropType, x.reverse, x.at = a.rule, a.opts.Type, a.reverse, now
		return x
	}
	ttl := a.opts.TTL
	if ttl == 0 {
		ttl = sessionTTL
	}
	return &session{rule: a.rule, by: by, drop: a.drop, dropType: a.opts.Type, permanent: a.opts.Permanent(), onLookup: a.opts.OnLookup, reverse: a.reverse, ttl: ttl, at: now, used: now}
}

// Looked applies the rules for a name a device looked up: names is the
// name and its CNAME chain, addrs what they led to, at the place as
// Flow.At. Which app of this computer asked does not matter: on most
// systems a service asks for all of them. A device of its server is its
// own app, and policies that are not for the one who asked stay out.
// killOnly: as Flow.KillOnly (the other policies are
// paused).
func (e *Engine) Looked(s *Sessions, device, at string, names []string, addrs []netip.Addr, killOnly bool) {
	if len(addrs) == 0 {
		return
	}
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || len(p.steps.list) == 0 || killOnly && !p.keeps(e.cfg.PlaceOf(p.p, at)) {
			continue
		}
		if device == "" && len(p.apps) > 0 && !slices.ContainsFunc(p.apps, func(r config.AppRule) bool { return r.Kind != config.AppDevice }) {
			continue // only for devices
		}
		if device != "" {
			if _, covered := p.dests(config.App{Device: device}, nil); !covered {
				continue
			}
		}
		r := p.match(Flow{Names: names})
		list, drops := p.steps.matching(names)
		if len(list) == 0 || r.Excluded != "" || r.Drop || !drops && beforeSteps(r) {
			continue
		}
		f := Flow{App: config.App{Device: device}, Names: names}
		s.mu.Lock()
		acts := p.steps.actions(s, f, list)
		for _, f.Dst = range addrs {
			if _, out := inNets(p.excl, f.Dst); !out {
				p.steps.locked(s, p.p.ID, f, acts, list, whenLooked)
			}
		}
		s.mu.Unlock()
	}
	s.changed()
}

// beforeSteps: the match is of a session: rule or of a name after if:,
// which come before the names of route: rules and of the parts of if:
// rules.
func beforeSteps(r match.Result) bool { return r.Session || len(r.Cond) > 0 }

// route: one of the rules can route a site. One that only blocks does not
// turn a policy for whole apps into one for the sites after if:.
func (t *steps) route() bool {
	return slices.ContainsFunc(t.list, func(st match.Step) bool {
		return st.Route != nil && slices.ContainsFunc(st.Route.Branches(), func(b *match.Action) bool { return b.Kind == match.ActRoute })
	})
}

// shares says that a rule names a device or a group in share=, which this
// device does not apply.
func (t *steps) shares() bool {
	named := func(o match.Opts) bool {
		return slices.ContainsFunc(o.Share, func(v string) bool { return !strings.EqualFold(v, match.ShareGlobal) })
	}
	return slices.ContainsFunc(t.list, func(st match.Step) bool {
		if st.Drop != nil {
			return named(st.Drop.Opts)
		}
		return slices.ContainsFunc(st.Route.Branches(), func(b *match.Action) bool { return named(b.Opts) })
	})
}
