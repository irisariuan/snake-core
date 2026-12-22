package decide

import (
	"net/netip"
	"slices"
	"sort"

	"github.com/irisariuan/snake-core/config"
)

// Prefixes is a set of address ranges that is fast to search: a large
// network announces more than ten thousand.
type Prefixes struct {
	// sorted by address; none holds another, so at most one can hold an
	// address: the last that starts at or before it.
	list []netip.Prefix
}

// NewPrefixes makes the set of an autonomous system's announced ranges.
// Ranges that cannot be a single network's are left out, so that a wrong
// announcement does not make a rule take everything or the local network.
// nil: nothing is left.
func NewPrefixes(all []netip.Prefix) *Prefixes {
	list := make([]netip.Prefix, 0, len(all))
	for _, p := range all {
		if !p.IsValid() || p.Addr().Is4In6() || config.LocalNetwork(p.Addr()) {
			continue
		}
		least := 16
		if p.Addr().Is4() {
			least = 8
		}
		if p.Bits() < least {
			continue
		}
		list = append(list, p.Masked())
	}
	slices.SortFunc(list, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := list[:0]
	for _, p := range list {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return &Prefixes{list: slices.Clip(out)}
}

// Contains reports whether one of the ranges holds a.
func (s *Prefixes) Contains(a netip.Addr) bool {
	i := sort.Search(len(s.list), func(i int) bool { return a.Less(s.list[i].Addr()) })
	return i > 0 && s.list[i-1].Contains(a)
}

// Len is the number of ranges.
func (s *Prefixes) Len() int { return len(s.list) }
