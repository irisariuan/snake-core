package engine

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// names remembers which names each address was looked up under, so a
// connection to an address can be matched against domain rules.
type names struct {
	mu sync.Mutex
	m  map[netip.Addr]nameEntry
	// aliases are the CNAME chains of the names that have one, by name.
	aliases map[string]aliasEntry
	max     int
	now     func() time.Time
}

type nameEntry struct {
	names []string // queried name first, then its CNAME chain
	// others are those of the lookups of other names before that led to
	// the same address, newest first (at most othersMax).
	others [][]string
	exp    time.Time
}

// aliasEntry is a name's CNAME chain: the name itself, then its targets.
type aliasEntry struct {
	chain []string
	exp   time.Time
}

const othersMax = 7

// aliasLife is how long a name's CNAME chain counts for its next lookups.
// Far longer than its TTL: once it is forgotten, a lookup leaves outside
// the tunnel again. Every answer renews or corrects it; the end is for a
// name that moved while its policy's tunnel could not ask.
const aliasLife = 24 * time.Hour

// minNameLife: programs keep using an address after its DNS TTL ran out
// (connection pools, their own caches), so entries live at least this
// long.
const minNameLife = 10 * time.Minute

func newNames(max int) *names {
	return &names{m: map[netip.Addr]nameEntry{}, aliases: map[string]aliasEntry{}, max: max, now: time.Now}
}

func (n *names) add(addr netip.Addr, chain []string, ttl time.Duration) {
	if ttl < minNameLife {
		ttl = minNameLife
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if len(n.m) >= n.max {
		for a, e := range n.m {
			if now.After(e.exp) {
				delete(n.m, a)
			}
		}
		// Still full: drop arbitrary entries; a missing name only means
		// the connection is matched by address.
		for a := range n.m {
			if len(n.m) < n.max {
				break
			}
			delete(n.m, a)
		}
	}
	addr = addr.Unmap()
	e := nameEntry{names: chain, exp: now.Add(ttl)}
	if old, ok := n.m[addr]; ok && !now.After(old.exp) {
		if old.exp.After(e.exp) {
			e.exp = old.exp
		}
		if old.names[0] == chain[0] {
			e.others = old.others
		} else {
			// A new list: getNamed may still read the old one.
			e.others = append(make([][]string, 0, min(len(old.others)+1, othersMax)), old.names)
			for _, o := range old.others {
				if len(e.others) < othersMax && o[0] != chain[0] {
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
	if _, ok := n.aliases[name]; !ok && len(n.aliases) >= n.max {
		for old := range n.aliases { // any one
			delete(n.aliases, old)
			break
		}
	}
	n.aliases[name] = aliasEntry{a.chain, n.now().Add(aliasLife)}
}

// alias is the CNAME chain name had when it was last looked up, the name
// first; nil when it had none or is not known.
func (n *names) alias(name string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.aliases[name]
	if !ok || n.now().After(e.exp) {
		return nil
	}
	return e.chain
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
		if o[0] == name {
			return o
		}
	}
	for _, o := range append([][]string{e.names}, e.others...) {
		if strings.HasPrefix(o[0], name+".") {
			return append([]string{name}, o...)
		}
	}
	return append([]string{name}, e.names...)
}
