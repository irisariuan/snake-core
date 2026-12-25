package ruleset

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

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
// The router's own engine decides when a name is looked up, all it can see.
// Here each new connection is seen with its names, so it decides too, by what
// is open at that moment. What only a lookup can mean stays with lookups:
// onlookup=1 counts from one and set=toggle flips at one.
//
// A router, whose kernel carries the connections, uses Sessions the other way
// round: it tells what is open from time to time (SetOpen), ends what ran out
// (Sweep) and writes what is left (List) into its firewall.

// SessionTTL is how long a session lasts after its last connection
// unless its rule (ttl=) or Sessions.TTL says so: the router's session_ttl
// default.
const SessionTTL = 10 * time.Minute

// MaxSessions bounds the sessions each device may cause, so that one
// device cannot push out another's.
const MaxSessions = 4096

// everyone is the device of a session shared with every device
// (share=global). A name of a device never has a line end.
const everyone = "\n"

// Sessions is what is remembered between connections: the ones open now,
// for the conditions, and what the rules decided for each address. It
// outlives the Rules, which are replaced whenever the configuration
// changes. The zero Sessions is not usable: call NewSessions.
type Sessions struct {
	mu sync.Mutex
	// opens counts the open connections by address and device, names
	// those of each device by the names they are known by.
	opens map[netip.Addr]map[string]int
	names map[string]map[string]int
	m     map[devAddr]map[site]session
	count map[string]int // sessions in m by the device that caused them
	// named counts the sessions with a session.share, by address and the
	// device whose they are.
	named map[netip.Addr]map[string]int
	// open are the connections of the last SetOpen (Open.key).
	open   map[string][]*Conn
	openAt time.Time
	// noted: Sweep has noted their use since, by who was meant then.
	noted bool
	// ended are the policies that lost a session since the last Sweep.
	ended map[int]bool
	// swept is when Sweep was last called.
	swept time.Time
	// dirty: a permanent session changed since OnChange was called.
	dirty bool
	// Now is the clock; set before use, in tests.
	Now func() time.Time
	// OnChange, when set (before use), is called after the sessions that
	// never expire changed. It must return at once: a connection waits.
	OnChange func()
	// TTL, when set (before use), is how long a session lasts whose rule
	// does not say (0: SessionTTL). It is called with Sessions locked.
	TTL func() time.Duration
	// Member, when set (before use), reports whether a device is meant by a
	// share= value: a group, a device or a network. nil: sessions are
	// shared with everyone or no one (see Rules.Shares). It is called for
	// each connection, with Sessions locked.
	Member func(share, device string) bool
	// ByAddress, set before use: an address has one decision for a device,
	// the latest, whatever name it was made for, and share=global is one of
	// its shares like the others. For a program that routes by address, such
	// as a router's firewall.
	ByAddress bool
	// Limit, set before use, is how many sessions there can be (0:
	// MaxSessions for each device). Those that end soonest give way.
	Limit int
}

type devAddr struct {
	device string // Flow.Device, or everyone
	addr   netip.Addr
}

// site is what an address has a session for: several sites can share
// one, and what is decided for one is not for the others.
type site struct {
	policy int
	name   string // as looked up; "" with Sessions.ByAddress
}

func (s *Sessions) site(policy int, name string) site {
	if s.ByAddress {
		name = ""
	}
	return site{policy, name}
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
	name      string // the site's, as looked up
	by        string // the device whose lookup or connection it was
	drop      bool
	dropType  string // its type=
	permanent bool   // ttl=-1
	onLookup  bool
	reverse   bool // by the address's reverse DNS name (Flow.Reverse)
	ttl       time.Duration
	share     []string  // of share=; without global, but with Sessions.ByAddress
	at        time.Time // decided
	used      time.Time // the ttl counts from here
	// until: with Sessions.ByAddress it lasts at least as long as what was
	// decided before for another site.
	until time.Time
}

// ends is when it ends if it is not used again.
func (x session) ends() time.Time {
	if t := x.used.Add(x.ttl); t.After(x.until) {
		return t
	}
	return x.until
}

// NewSessions makes an empty Sessions.
func NewSessions() *Sessions {
	return &Sessions{opens: map[netip.Addr]map[string]int{}, named: map[netip.Addr]map[string]int{}, ended: map[int]bool{}, names: map[string]map[string]int{}, m: map[devAddr]map[site]session{}, count: map[string]int{}, Now: time.Now}
}

// add changes a count kept by address and device.
func add(m map[netip.Addr]map[string]int, k devAddr, n int) {
	if m[k.addr] == nil {
		m[k.addr] = map[string]int{}
	}
	if m[k.addr][k.device] += n; m[k.addr][k.device] <= 0 {
		if delete(m[k.addr], k.device); len(m[k.addr]) == 0 {
			delete(m, k.addr)
		}
	}
}

// Opened notes that the device (Flow.Device) has a connection to
// addr, known by names. Call Close on the result when it ends.
func (s *Sessions) Opened(device string, names []string, addr netip.Addr) *Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opened(device, names, addr)
}

func (s *Sessions) opened(device string, names []string, addr netip.Addr) *Conn {
	c := &Conn{s: s, key: devAddr{device, addr.Unmap()}, names: names}
	for _, k := range c.keys() {
		// A session that ended does not come back with the connection.
		for id, x := range s.m[k] {
			if !s.alive(k, x) {
				s.del(k, id)
			}
		}
	}
	s.eachShared(c.key, nil, func(k devAddr, id site, x session) {
		if !s.alive(k, x) {
			s.del(k, id)
		}
	})
	add(s.opens, c.key, 1)
	if s.names[device] == nil {
		s.names[device] = map[string]int{}
	}
	for _, n := range names {
		s.names[device][n]++
	}
	return c
}

// Open is a connection for SetOpen, as for Opened.
type Open struct {
	Device string
	Names  []string
	Addr   netip.Addr
}

// key is the same text for connections that count the same.
func (o Open) key() string {
	return o.Device + "\n" + o.Addr.Unmap().String() + "\n" + strings.Join(o.Names, "\n")
}

// SetOpen says which connections are open now, all of them, instead of Opened
// and Close for each. Only those that are new or gone cost more than a look.
func (s *Sessions) SetOpen(conns []Open) {
	now := make(map[string][]*Conn, len(conns))
	keys := make([]string, len(conns))
	for i, c := range conns {
		keys[i] = c.key()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range conns {
		k := keys[i]
		if was := s.open[k]; len(was) > 0 {
			now[k], s.open[k] = append(now[k], was[0]), was[1:]
			continue
		}
		now[k] = append(now[k], s.opened(c.Device, slices.Clone(c.Names), c.Addr))
	}
	last := s.openAt // they were last seen then; when they ended is not known
	if s.noted {
		last = time.Time{}
	}
	for _, was := range s.open {
		for _, c := range was {
			c.once.Do(func() { c.end(last) })
		}
	}
	s.open, s.openAt, s.noted = now, s.Now(), false
}

// eachShared calls f for the sessions other devices share with k's by name.
// fit, if not nil, says which count: asking Member costs more.
func (s *Sessions) eachShared(k devAddr, fit func(id site, x session) bool, f func(k devAddr, id site, x session)) {
	if s.Member == nil || len(s.named[k.addr]) == 0 {
		return
	}
	for d := range s.named[k.addr] {
		if d == k.device {
			continue
		}
		o := devAddr{d, k.addr}
		for id, x := range s.m[o] {
			if len(x.share) > 0 && (fit == nil || fit(id, x)) && s.shares(x, k.device) {
				f(o, id, x)
			}
		}
	}
}

// shares: the session is for this device too, by name.
func (s *Sessions) shares(x session, device string) bool {
	return s.Member != nil && slices.ContainsFunc(x.share, func(v string) bool { return v == match.ShareGlobal || s.Member(v, device) })
}

func (c *Conn) keys() [2]devAddr { return [2]devAddr{c.key, {everyone, c.key.addr}} }

// Close notes that the connection ended: the time its address's sessions
// have left counts from now.
func (c *Conn) Close() { c.once.Do(c.close) }

func (c *Conn) close() {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.end(c.s.Now())
}

// end is close with s.mu held.
func (c *Conn) end(at time.Time) {
	s := c.s
	add(s.opens, c.key, -1)
	use := func(k devAddr, id site, x session) {
		// The connection is a use of a session that routes, not of
		// one that blocks.
		if !x.drop && !x.onLookup && at.After(x.used) {
			x.used = at
			s.m[k][id] = x
		}
	}
	for _, k := range c.keys() {
		for id, x := range s.m[k] {
			use(k, id, x)
		}
	}
	s.eachShared(c.key, nil, use)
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

// alive: the session has not ended. With Sweep it ends only there: a
// connection or attempt told after that may have been in time.
func (s *Sessions) alive(k devAddr, x session) bool {
	now := s.swept
	if now.IsZero() {
		now = s.Now()
	}
	return x.permanent || now.Before(x.ends()) || !x.drop && !x.onLookup && s.inUse(k, x)
}

// inUse: a device the session is for has a connection to its address.
func (s *Sessions) inUse(k devAddr, x session) bool {
	open := s.opens[k.addr]
	if k.device == everyone {
		return len(open) > 0
	}
	if open[k.device] > 0 {
		return true
	}
	if len(x.share) > 0 {
		for d := range open {
			if s.shares(x, d) {
				return true
			}
		}
	}
	return false
}

// Size is how many connections are open, and how many sessions the device
// caused. It goes through all open connections: not for each new one.
func (s *Sessions) Size(device string) (open, sessions int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.opens {
		for _, n := range m {
			open += n
		}
	}
	return open, s.count[device]
}

// put keeps a session (x.by says whose). s.mu is held, as for the others.
func (s *Sessions) put(k devAddr, id site, x session) {
	old, had := s.m[k][id]
	if !had || old.by != x.by {
		if s.Limit > 0 {
			s.total(s.Limit)
		} else if s.count[x.by] >= MaxSessions {
			s.trim(x.by)
		}
		s.del(k, id)
		s.count[x.by]++
	} else if len(old.share) > 0 {
		add(s.named, k, -1)
	}
	if len(x.share) > 0 {
		add(s.named, k, 1)
	}
	if x.permanent && (!had || !old.permanent || old.drop != x.drop || old.dropType != x.dropType || old.rule != x.rule || old.name != x.name || old.reverse != x.reverse || !slices.Equal(old.share, x.share)) || had && old.permanent && !x.permanent {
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
	s.ended[id.policy] = true
	if s.count[x.by]--; s.count[x.by] <= 0 {
		delete(s.count, x.by)
	}
	if len(x.share) > 0 {
		add(s.named, k, -1)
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
	now := s.Now()
	var all []entry
	for k, m := range s.m {
		for id, x := range m {
			if x.by == by {
				all = append(all, entry{k, id, x})
			}
		}
	}
	for _, e := range all {
		if !s.alive(e.k, e.x) {
			s.del(e.k, e.id)
		}
	}
	const left = MaxSessions * 3 / 4
	if s.count[by] < MaxSessions {
		return
	}
	for i, e := range all {
		// used is only noted when a connection ends.
		if !e.x.drop && !e.x.onLookup && s.inUse(e.k, e.x) {
			all[i].x.used = now
		}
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

// total makes room when there are limit sessions: a sixteenth goes, those that
// end soonest first, the permanent ones last.
func (s *Sessions) total(limit int) {
	n := 0
	for _, c := range s.count {
		n += c
	}
	if n < limit {
		return
	}
	type entry struct {
		k         devAddr
		id        site
		permanent bool
		ends      time.Time
	}
	now := s.Now()
	all := make([]entry, 0, n)
	for k, m := range s.m {
		for id, x := range m {
			t := s.told(k, id, x)
			if in := now.Add(x.ttl); t.InUse && in.After(t.Ends) {
				t.Ends = in // it goes on, however long ago SetOpen was
			}
			all = append(all, entry{k, id, x.permanent, t.Ends})
		}
	}
	slices.SortFunc(all, func(a, b entry) int {
		if a.permanent != b.permanent {
			return btoi(a.permanent) - btoi(b.permanent)
		}
		return a.ends.Compare(b.ends)
	})
	for _, e := range all[:n-limit+max(limit/16, 1)] {
		s.del(e.k, e.id)
	}
}

// Changed calls OnChange if a permanent session changed.
func (s *Sessions) Changed() {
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
	Share  []string   `json:"share,omitempty"`  // the other values of share=, all with ByAddress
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
			out = append(out, x.saved(k, id))
		}
	}
	slices.SortFunc(out, func(a, b SavedSession) int { return a.At.Compare(b.At) })
	return out
}

func (x session) saved(k devAddr, id site) SavedSession {
	return SavedSession{Policy: id.policy, Device: x.by, Shared: k.device == everyone, Share: x.share, Name: x.name, Addr: k.addr, Rule: x.rule, Drop: x.drop, Type: x.dropType, Reverse: x.reverse, At: x.at}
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
		s.put(k, s.site(v.Policy, v.Name), session{rule: v.Rule, name: v.Name, by: v.Device, drop: v.Drop, dropType: v.Type, permanent: true, reverse: v.Reverse, share: v.Share, at: v.At, used: v.At})
	}
	s.dirty = false
}

// Session is one of List.
type Session struct {
	SavedSession
	Permanent bool
	// OnLookup: only a lookup makes it last longer, not a connection.
	OnLookup bool
	TTL      time.Duration
	// InUse: a connection uses it now.
	InUse bool
	// Ends is when it ends if it is not used again (zero: Permanent).
	Ends time.Time
}

// List lists the sessions that have not ended, the latest decision last. A
// session with Shared stands beside the device's own.
func (s *Sessions) List() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for k, m := range s.m {
		for id, x := range m {
			if !s.alive(k, x) {
				continue
			}
			out = append(out, s.told(k, id, x))
		}
	}
	slices.SortFunc(out, func(a, b Session) int {
		return cmp.Or(a.At.Compare(b.At), a.Addr.Compare(b.Addr), strings.Compare(a.Device, b.Device), strings.Compare(a.Name, b.Name),
			cmp.Compare(a.Policy, b.Policy), cmp.Compare(btoi(a.Shared), btoi(b.Shared)))
	})
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Decision is what a rule decided, for Decide.
type Decision struct {
	Rule string // "": no rule, but something else the program learned
	Name string // the site's
	Drop bool
	Opts match.Opts
}

// Decide keeps what a program decided by itself about addresses for a device,
// as Looked does for the rules it knows. One without a Rule makes a session
// last longer and changes nothing else of it. For Sessions with ByAddress.
func (s *Sessions) Decide(policy int, device string, addrs []netip.Addr, d Decision) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	a := action{rule: d.Rule, drop: d.Drop, opts: d.Opts}
	for _, addr := range addrs {
		k, id := devAddr{device, addr.Unmap()}, s.site(policy, d.Name)
		var cur *session
		x, had := s.m[k][id]
		if had && s.alive(k, x) {
			x, _ = s.seen(k, x)
			cur = &x
		}
		if d.Rule == "" && cur != nil && cur.drop == d.Drop {
			if t := now.Add(s.ttl()); t.After(cur.ends()) {
				cur.until = t
			}
		} else {
			cur = a.apply(s, cur, d.Name, device, now)
		}
		switch {
		case cur != nil:
			s.put(k, id, *cur)
		case had:
			s.del(k, id)
		}
	}
}

// Restore adds sessions that List or At gave, or that a program kept by itself.
// One without Ends and not Permanent lasts its TTL from now.
func (s *Sessions) Restore(list []Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	for _, v := range list {
		if !v.Addr.IsValid() {
			continue
		}
		k := devAddr{v.Device, v.Addr.Unmap()}
		if v.Shared {
			k.device = everyone
		}
		x := session{rule: v.Rule, name: v.Name, by: v.Device, drop: v.Drop, dropType: v.Type, permanent: v.Permanent, onLookup: v.OnLookup, reverse: v.Reverse, share: v.Share, ttl: v.TTL, at: v.At, used: now, until: v.Ends}
		if !v.Ends.IsZero() {
			x.used = v.Ends.Add(-v.TTL)
		}
		s.put(k, s.site(v.Policy, v.Name), x)
	}
}

// At is the device's session for an address, with ByAddress.
func (s *Sessions) At(policy int, device string, addr netip.Addr) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, id := devAddr{device, addr.Unmap()}, s.site(policy, "")
	x, ok := s.m[k][id]
	if !ok || !s.alive(k, x) {
		return Session{}, false
	}
	return s.told(k, id, x), true
}

// Len is how many sessions there are.
func (s *Sessions) Len() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.count {
		n += c
	}
	return n
}

// told is the session for List.
func (s *Sessions) told(k devAddr, id site, x session) Session {
	v := Session{SavedSession: x.saved(k, id), Permanent: x.permanent, OnLookup: x.onLookup, TTL: x.ttl}
	if !x.permanent {
		x, v.InUse = s.seen(k, x)
		v.Ends = x.ends()
	}
	return v
}

// seen is the session with the time a connection was last seen to use it, and
// whether one does now.
func (s *Sessions) seen(k devAddr, x session) (session, bool) {
	if x.drop || x.onLookup || !s.inUse(k, x) {
		return x, false
	}
	at := s.openAt
	if at.IsZero() {
		at = s.Now()
	}
	if at.After(x.used) {
		x.used = at
	}
	return x, true
}

// End ends the sessions that which picks, also permanent ones. It is called with
// Sessions locked.
func (s *Sessions) End(which func(SavedSession) bool) {
	s.mu.Lock()
	for k, m := range s.m {
		for id, x := range m {
			if which(x.saved(k, id)) {
				s.del(k, id)
			}
		}
	}
	s.mu.Unlock()
	s.Changed()
}

// Sweep takes out the sessions that ended until now and returns the policies
// that lost one since the last Sweep, for whatever reason. Without it one goes
// when its address is used again, or when its device has MaxSessions; once
// called, only here, so call it from time to time, after SetOpen and Used.
func (s *Sessions) Sweep() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	s.swept, s.noted = now, true
	for k, m := range s.m {
		for id, x := range m {
			if !s.alive(k, x) {
				s.del(k, id)
			} else if x, in := s.seen(k, x); in {
				m[id] = x // whoever the session is shared with later
			}
		}
	}
	ended := slices.Sorted(maps.Keys(s.ended))
	clear(s.ended)
	return ended
}

// Used notes an attempt to reach what the device's sessions, and those shared
// with everyone, block at an address: with it their time counts anew, as a
// connection does for those that route. An attempt of a device that others
// share theirs with is told for each of them.
func (s *Sessions) Used(policy int, device string, addr netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := Conn{key: devAddr{device, addr.Unmap()}}
	now := s.Now()
	use := func(k devAddr, id site, x session) {
		if id.policy == policy && x.drop && !x.onLookup && s.alive(k, x) {
			x.used = now
			s.m[k][id] = x
		}
	}
	for _, k := range c.keys() {
		for id, x := range s.m[k] {
			use(k, id, x)
		}
	}
}

// Prune ends the sessions of rules that are gone: of removed policies, and
// of rules removed or changed. texts gives the Texts of a policy's rules (nil:
// the policy has none, or is gone); it is asked for the policies that have
// sessions, while connections go on. Call it after new rules are in use.
func (s *Sessions) Prune(texts func(policy int) map[string]bool) {
	s.mu.Lock()
	rules := map[int]map[string]bool{}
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
	for id := range rules {
		rules[id] = texts(id)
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
	s.Changed()
}

// Texts are the texts of the if:, route: and drop[...]: rules. The map is not
// to be changed.
func (d *Rules) Texts() map[string]bool { return d.steps.rules }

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
func (t *steps) decide(s *Sessions, policy int, f Flow, list []match.Step) (rule string, what Found, drop string) {
	if len(t.list) == 0 || len(list) == 0 && (len(f.Names) > 0 || s == nil) {
		return "", None, ""
	}
	if f.Lookup {
		// The name of a route action is asked for where its connections
		// may go, whatever the condition says now (a router does the
		// same): a session can outlast the condition.
		for _, st := range list {
			if st.Route != nil && slices.ContainsFunc(st.Route.Branches(), func(b *match.Action) bool {
				return b.Kind == match.ActRoute && slices.ContainsFunc(f.Names, b.Match)
			}) {
				return st.Raw(), Route, ""
			}
		}
		// Blocking is for connections. The policy's other rules say
		// where the name is asked for, not directly past its tunnel.
		return "", None, ""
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
		s.Changed()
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
			cond := st.Route.If == nil || s.holds(st.Route.If, f.Device)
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
func (t *steps) locked(s *Sessions, policy int, f Flow, acts []action, list []match.Step, why when) (rule string, what Found, drop string) {
	now := s.Now()
	device := f.Device
	addr := f.Dst.Unmap()

	// cur is the device's own session for the site and the shared one.
	keys := [2]devAddr{{device, addr}, {everyone, addr}}
	var ids [2]site
	var had [2]bool
	var cur [2]*session
	if addr.IsValid() {
		for i, k := range keys {
			if len(f.Names) > 0 {
				ids[i] = s.site(policy, f.Names[0])
				x, ok := s.m[k][ids[i]]
				had[i] = ok
				if ok && s.alive(k, x) && (s.ByAddress || slices.ContainsFunc(list, func(st match.Step) bool { return st.Raw() == x.rule })) {
					if s.ByAddress {
						x, _ = s.seen(k, x)
					}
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
				if id.policy == policy && t.rules[x.rule] && (x.by == "" || x.by == device) && s.alive(k, x) && (cur[i] == nil || x.at.After(cur[i].at)) {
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
	name := ""
	if len(f.Names) > 0 {
		name = f.Names[0]
	}
	for _, a := range acts {
		if !looked && a.lookupOnly() {
			continue
		}
		for i := range cur {
			if i == 1 && (s.ByAddress || !slices.Contains(a.opts.Share, match.ShareGlobal)) {
				// The device's own session, shared before, ends or is
				// replaced for all.
				if x := cur[1]; x != nil && x.by == device && a.ends(x) {
					cur[1] = nil
				}
				continue
			}
			n := ids[i].name
			if s.ByAddress {
				n = name
			}
			cur[i] = a.apply(s, cur[i], n, device, now)
		}
	}

	// The later decision counts, the device's own when they are of the
	// same moment.
	win := cur[0]
	if win == nil || cur[1] != nil && cur[1].at.After(win.at) {
		win = cur[1]
	}
	// What other devices share with this one by name is theirs: it is not
	// changed here. With ByAddress it counts for a flow without names too,
	// unlike what is shared with everyone above: there share= is for the
	// address, and whoever wrote the rule named the devices.
	var theirs struct {
		k  devAddr
		id site
	}
	if addr.IsValid() && why != whenLooked {
		s.eachShared(keys[0], func(id site, x session) bool {
			return id.policy == policy && t.rules[x.rule] && (s.ByAddress || len(f.Names) > 0 && id == s.site(policy, f.Names[0])) && !(f.leftOut && x.reverse) && (win == nil || x.at.After(win.at))
		}, func(k devAddr, id site, x session) {
			if s.alive(k, x) {
				win, theirs.k, theirs.id = &x, k, id
			}
		})
	}
	if why != whenAsked && addr.IsValid() {
		if why == whenOpened && win != nil && !win.onLookup {
			win.used = now
			if theirs.k.addr.IsValid() {
				s.m[theirs.k][theirs.id] = *win
			}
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
		return "", None, ""
	case win.drop:
		return win.rule, Drop, win.dropType
	}
	return win.rule, Route, ""
}

// ends: the action switches the session off or decides otherwise.
func (a action) ends(x *session) bool {
	same, mode := x.drop == a.drop, a.opts.SetMode()
	off := mode == match.SetOff || mode == match.SetToggle && same
	return same == off
}

// share is session.share.
func (a action) share(s *Sessions) (out []string) {
	for _, v := range a.opts.Share {
		if s.ByAddress || v != match.ShareGlobal {
			out = append(out, v)
		}
	}
	return out
}

func (s *Sessions) ttl() time.Duration {
	if s.TTL != nil {
		if d := s.TTL(); d > 0 {
			return d
		}
	}
	return SessionTTL
}

// apply does the action to a session (nil: none) and returns what it
// becomes, as the router's AddSessions.
func (a action) apply(s *Sessions, x *session, name, by string, now time.Time) *session {
	same := x != nil && x.drop == a.drop
	mode := a.opts.SetMode()
	switch {
	case mode == match.SetOff || mode == match.SetToggle && same:
		// Ends one of its kind; one of the other kind is left alone.
		if same {
			return nil
		}
		return x
	case same && x.permanent && s.ByAddress && !a.opts.Permanent():
		x.at = now // a timed rule for another site changes nothing
		return x
	case same && x.permanent:
		// A timed rule does not shorten a permanent session.
		x.rule, x.name, x.dropType, x.reverse, x.share, x.at = a.rule, name, a.opts.Type, a.reverse, a.share(s), now
		return x
	}
	ttl := a.opts.TTL
	if ttl == 0 {
		ttl = s.ttl()
	}
	y := &session{rule: a.rule, name: name, by: by, drop: a.drop, dropType: a.opts.Type, permanent: a.opts.Permanent(), onLookup: a.opts.OnLookup, reverse: a.reverse, share: a.share(s), ttl: ttl, at: now, used: now}
	if s.ByAddress && same && !x.onLookup {
		y.until = x.ends()
	}
	return y
}

// Looked applies the if:, route: and drop[...]: rules for a name a device
// looked up: names is the name and its CNAME chain, addrs what they led to.
// Call Changed on s when all policies had their turn.
func (d *Rules) Looked(s *Sessions, policy int, device string, names []string, addrs []netip.Addr) {
	if len(addrs) == 0 || len(d.steps.list) == 0 {
		return
	}
	r := d.match(Flow{Names: names})
	list, drops := d.steps.matching(names)
	if len(list) == 0 || r.Excluded != "" || r.Drop || !drops && beforeSteps(r) {
		return
	}
	f := Flow{Device: device, Names: names}
	s.mu.Lock()
	defer s.mu.Unlock()
	acts := d.steps.actions(s, f, list)
	for _, f.Dst = range addrs {
		if _, out := inNets(d.excl, f.Dst); !out {
			d.steps.locked(s, policy, f, acts, list, whenLooked)
		}
	}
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

// shares says that a rule names a device or a group in share=, which Sessions
// do not know.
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
