package engine

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/decide"
)

// names remembers which names each address was looked up under, so a
// connection to an address can be matched against domain rules.
type names struct {
	mu sync.Mutex
	m  map[netip.Addr]nameEntry
	// aliases are the CNAME chains of the names that have one, by name.
	aliases map[string]aliasEntry
	// resolvers are where a program here looked each name up last.
	resolvers map[string]resolverEntry
	max       int
	now       func() time.Time
	tidied    time.Time // when tidyLocked looked last
	given     time.Time // when deviceNames gave it out last (Engine.devMu)
}

type resolverEntry struct {
	at  netip.AddrPort
	exp time.Time
}

type nameEntry struct {
	looked // the last one
	// others are the lookups of other names before that led to the same
	// address, newest first (at most othersMax). Never changed in place.
	others []looked
	exp    time.Time
}

// looked is a lookup that led to an address.
type looked struct {
	names []string // queried name first, then its CNAME chain
	// ledTo is where the redirect: rule leads that answered it, if one did.
	ledTo string
}

// aliasEntry is a name's CNAME chain: the name itself, then its targets.
type aliasEntry struct {
	chain []string
	exp   time.Time
	// avoid are tunnels (ids) that could not look the name up, until when.
	avoid map[string]time.Time
}

// othersMax: many sites share the addresses of the company that carries them.
const othersMax = 31

// aliasLife is how long a name's CNAME chain counts for its next lookups.
// Far longer than its TTL: once it is forgotten, a lookup leaves outside
// the tunnel again. Answers that lead to the same policy renew it.
const aliasLife = 24 * time.Hour

// A tunnel whose resolver does not know a name is not asked again by the
// name's alias for unknownLife, one that did not answer for silentLife.
const (
	unknownLife = 24 * time.Hour
	silentLife  = 5 * time.Minute
)

// minNameLife: programs keep using an address after its DNS TTL ran out
// (connection pools, their own caches), so entries live at least this
// long.
const minNameLife = 10 * time.Minute

// namesMax: names kept of this device's own programs. An iPhone gives the whole
// core about 50 MB, and a name takes up to 1 KB.
func namesMax(goos string) int {
	if goos == "ios" {
		return 10000
	}
	return 50000
}

// tidyEvery is how often what has run out leaves the memory. Without that it
// stays until there are max of them, which takes weeks, and then for good.
const tidyEvery = 5 * time.Minute

func newNames(max int) *names {
	return &names{m: map[netip.Addr]nameEntry{}, aliases: map[string]aliasEntry{}, max: max, now: time.Now}
}

// tidyLocked drops what has run out and counts no more, if it is time to.
func (n *names) tidyLocked() {
	now := n.now()
	if n.tidied.IsZero() {
		n.tidied = now
	}
	if now.Sub(n.tidied) < tidyEvery {
		return
	}
	n.tidied = now
	n.m = kept(n.m, func(e nameEntry) bool { return !now.After(e.exp) })
	n.aliases = kept(n.aliases, func(e aliasEntry) bool {
		if !now.After(e.exp) {
			return true
		}
		for _, until := range e.avoid { // learnAlias still takes these over
			if !now.After(until) {
				return true
			}
		}
		return false
	})
	n.resolvers = kept(n.resolvers, func(e resolverEntry) bool { return !now.After(e.exp) })
}

// kept is m with those that stay. It is a new map where some do not: one that
// has been large keeps its memory, however few are left in it.
func kept[K comparable, V any](m map[K]V, stays func(V) bool) map[K]V {
	n := 0
	for _, v := range m {
		if stays(v) {
			n++
		}
	}
	if n == len(m) {
		return m
	}
	out := make(map[K]V, n)
	for k, v := range m {
		if stays(v) {
			out[k] = v
		}
	}
	return out
}

// empty reports whether nothing is remembered that still counts.
func (n *names) empty() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tidyLocked()
	return len(n.m) == 0 && len(n.aliases) == 0 && len(n.resolvers) == 0
}

func (n *names) add(addr netip.Addr, chain []string, ttl time.Duration) {
	n.keep(addr, chain, ttl, "")
}

// keep is add; ledTo: a redirect: rule that leads there answered the lookup.
func (n *names) keep(addr netip.Addr, chain []string, ttl time.Duration, ledTo string) {
	if ttl < minNameLife {
		ttl = minNameLife
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tidyLocked()
	now := n.now()
	addr = addr.Unmap()
	if _, ok := n.m[addr]; !ok && len(n.m) >= n.max {
		for a, e := range n.m {
			if now.After(e.exp) {
				delete(n.m, a)
			}
		}
		// Still full: drop arbitrary entries; a missing name only means
		// the connection is matched by address. Some at once, or the next
		// address would look at all of them again.
		for a := range n.m {
			if len(n.m) < n.max-n.max/32 {
				break
			}
			delete(n.m, a)
		}
	}
	e := nameEntry{looked: looked{chain, ledTo}, exp: now.Add(ttl)}
	if old, ok := n.m[addr]; ok && !now.After(old.exp) {
		if old.exp.After(e.exp) {
			e.exp = old.exp
		}
		if old.names[0] == chain[0] {
			e.others = old.others
		} else {
			// A new list: getNamed may still read the old one.
			e.others = append(make([]looked, 0, min(len(old.others)+1, othersMax)), old.looked)
			for _, o := range old.others {
				if len(e.others) < othersMax && o.names[0] != chain[0] {
					e.others = append(e.others, o)
				}
			}
		}
	}
	n.m[addr] = e
}

// learnAlias keeps the CNAME chain of an answer. An answer with addresses
// and no CNAME says the name has none (any more).
func (n *names) learnAlias(a answer) {
	if len(a.chain) == 0 || len(a.chain) == 1 && len(a.addrs) == 0 {
		return
	}
	name := a.chain[0]
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(a.chain) == 1 {
		delete(n.aliases, name)
		return
	}
	n.setAliasLocked(name, aliasEntry{a.chain, n.now().Add(aliasLife), n.aliases[name].avoid})
}

// renewAlias keeps the chain for its next lookups; a name not known yet
// here gets it.
func (n *names) renewAlias(chain []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.setAliasLocked(chain[0], aliasEntry{chain, n.now().Add(aliasLife), n.aliases[chain[0]].avoid})
}

// avoidTunnel notes that tunnel id could not look up the name of chain:
// its alias does not send its lookups there for that long.
func (n *names) avoidTunnel(chain []string, id string, long time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.aliases[chain[0]]
	if !ok {
		e = aliasEntry{chain: chain, exp: n.now().Add(aliasLife)}
	}
	avoid := map[string]time.Time{id: n.now().Add(long)} // a new map: alias hands the old one out
	for t, until := range e.avoid {
		if t != id && !n.now().After(until) {
			avoid[t] = until
		}
	}
	e.avoid = avoid
	n.setAliasLocked(chain[0], e)
}

func (n *names) setAliasLocked(name string, e aliasEntry) {
	n.tidyLocked()
	if _, ok := n.aliases[name]; !ok && len(n.aliases) >= n.max {
		for old := range n.aliases { // any one
			delete(n.aliases, old)
			break
		}
	}
	n.aliases[name] = e
}

// alias is what is known of name's CNAME chain; chain is nil when it had
// none or is not known.
func (n *names) alias(name string) aliasEntry {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.aliases[name]
	if !ok || n.now().After(e.exp) {
		return aliasEntry{}
	}
	return e
}

// ledBy is where the redirect that v names led the last lookup of name that addr answered;
// "": it did not, or another rule did.
func (n *names) ledBy(addr netip.Addr, name string, v decide.Verdict) string {
	for _, l := range n.entry(addr).lookups() {
		if l.names[0] == name {
			if l.ledTo != "" && v.Leads(l.ledTo) {
				return l.ledTo
			}
			break
		}
	}
	return ""
}

// lookups are all of them, newest first.
func (e nameEntry) lookups() []looked {
	if len(e.names) == 0 {
		return nil
	}
	return append([]looked{e.looked}, e.others...)
}

func (n *names) get(addr netip.Addr) []string { return n.entry(addr).names }

func (n *names) entry(addr netip.Addr) nameEntry {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.m[addr.Unmap()]
	if !ok || n.now().After(e.exp) {
		return nameEntry{}
	}
	return e
}

// getNamed is the names of addr for a program that said it connects to
// name: of the lookups that led to addr, the one of that name. (A short
// name may have been looked up with a search domain behind it.) Without
// one, name goes before those of the last lookup, so what holds for the
// address as get knows it still counts.
func (n *names) getNamed(addr netip.Addr, name string) []string {
	e := n.entry(addr)
	if len(e.names) == 0 {
		return []string{name}
	}
	if e.names[0] == name {
		return e.names
	}
	for _, o := range e.others {
		if o.names[0] == name {
			return o.names
		}
	}
	for _, o := range e.lookups() {
		if strings.HasPrefix(o.names[0], name+".") {
			return append([]string{name}, o.names...)
		}
	}
	return append([]string{name}, e.names...)
}

// asked reports whether name was looked up and led to addr.
func (n *names) asked(addr netip.Addr, name string) bool {
	e := n.entry(addr)
	if len(e.names) > 0 && e.names[0] == name {
		return true
	}
	for _, o := range e.others {
		if o.names[0] == name {
			return true
		}
	}
	return false
}

// askedAt keeps that a program looked name up at a resolver.
func (n *names) askedAt(name string, resolver netip.AddrPort) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tidyLocked()
	if n.resolvers == nil {
		n.resolvers = map[string]resolverEntry{}
	}
	if _, ok := n.resolvers[name]; !ok && len(n.resolvers) >= n.max {
		for old := range n.resolvers { // any one
			delete(n.resolvers, old)
			break
		}
	}
	n.resolvers[name] = resolverEntry{resolver, n.now().Add(aliasLife)}
}

// resolverOf returns the resolver that name was looked up at last, for as long
// as its chain counts (aliasLife).
func (n *names) resolverOf(name string) (netip.AddrPort, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	r, ok := n.resolvers[name]
	if !ok || n.now().After(r.exp) {
		return netip.AddrPort{}, false
	}
	return r.at, true
}

func (n *names) forgetResolvers() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.resolvers = nil
}
