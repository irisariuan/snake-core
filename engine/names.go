package engine

import (
	"net/netip"
	"sync"
	"time"
)

// names remembers which names each address was looked up under, so a
// connection to an address can be matched against domain rules.
type names struct {
	mu  sync.Mutex
	m   map[netip.Addr]nameEntry
	max int
	now func() time.Time
}

type nameEntry struct {
	names []string // queried name first, then its CNAME chain
	exp   time.Time
}

// minNameLife: programs keep using an address after its DNS TTL ran out
// (connection pools, their own caches), so entries live at least this
// long.
const minNameLife = 10 * time.Minute

func newNames(max int) *names {
	return &names{m: map[netip.Addr]nameEntry{}, max: max, now: time.Now}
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
	n.m[addr.Unmap()] = nameEntry{names: chain, exp: now.Add(ttl)}
}

func (n *names) get(addr netip.Addr) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.m[addr.Unmap()]
	if !ok || n.now().After(e.exp) {
		return nil
	}
	return e.names
}
