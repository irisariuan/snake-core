package policysync

import (
	"cmp"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
)

// changedSet is a list that is a set: the old one with changes, in the old
// order.
func changedSet(old, adding []string, removing set) any {
	out := filter(old, func(x string) bool { return !removing[x] })
	for _, a := range adding {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return list(out)
}

// mergedOrder makes one order out of two that came from base. Whoever moved
// something wins; when both did, theirs does (clash). What only one has stays
// behind what it follows there.
func mergedOrder(base, mine, theirs []string) (order []string, clash bool) {
	m, t, b := setOf(mine), setOf(theirs), setOf(base)
	both := func(x string) bool { return m[x] && t[x] && b[x] }
	was, here, there := filter(base, both), filter(mine, both), filter(theirs, both)
	movedHere, movedThere := !slices.Equal(here, was), !slices.Equal(there, was)
	out, other := slices.Clone(theirs), mine
	if movedHere && !movedThere {
		out, other = slices.Clone(mine), theirs
	}
	has := setOf(out)
	for i, k := range other {
		if !has.insert(k) {
			continue
		}
		// Two lists that never met: theirs, then mine.
		at := 0
		if len(base) == 0 {
			at = len(out)
		}
		if i > 0 {
			if j := slices.Index(out, other[i-1]); j >= 0 {
				at = j + 1
			}
		}
		out = slices.Insert(out, at, k)
	}
	return out, movedHere && movedThere && !slices.Equal(here, there)
}

func ranks(order []string) map[string]int {
	out := make(map[string]int, len(order))
	for i, k := range order {
		if _, ok := out[k]; !ok {
			out[k] = i
		}
	}
	return out
}

// groupFolders keeps each folder's policies (and folders) next to each other,
// as the apps show them (SnakeKit's PolicyTree), and places the folders with
// no policies.
func groupFolders(c *config.Config) {
	type row struct {
		at, policy, n int // the place; 0: a folder, 1: a policy; the order in one place
	}
	first := map[string]int{} // the first folder of a name counts
	for i, f := range c.Folders {
		if _, ok := first[f.Name]; !ok && f.Name != "" {
			first[f.Name] = i
		}
	}
	up := map[string]string{}
	for n, i := range first {
		p := c.Folders[i].Parent
		if _, ok := first[p]; ok && p != n {
			up[n] = p
		}
	}
	// chain is a folder and those that it is in, innermost first; ok: no loop.
	chain := func(n string) (out []string, ok bool) {
		for ; n != ""; n = up[n] {
			if _, known := first[n]; !known {
				return out, true
			}
			if slices.Contains(out, n) {
				return out, false
			}
			out = append(out, n)
		}
		return out, true
	}
	// A folder in a loop of folders, or below one, shows at the top level.
	for _, n := range sorted(first) {
		if _, ok := chain(n); !ok {
			delete(up, n)
		}
	}
	holds := map[string]int{} // each folder's first policy, at any depth
	rows := map[string][]row{}
	ids := map[int]bool{}
	var twice []config.Policy
	for i, p := range c.Policies {
		if ids[p.ID] {
			twice = append(twice, p)
			continue
		}
		ids[p.ID] = true
		in, _ := chain(p.Folder)
		for _, n := range in {
			if _, ok := holds[n]; !ok {
				holds[n] = i
			}
		}
		if len(in) == 0 {
			rows[""] = append(rows[""], row{i, 1, i})
		} else {
			rows[in[0]] = append(rows[in[0]], row{i, 1, i})
		}
	}
	total := len(c.Policies)
	for n, i := range first {
		at, ok := holds[n]
		if !ok {
			at = total
			if a := c.Folders[i].At; a != nil {
				at = min(max(*a, 0), total)
			}
		}
		rows[up[n]] = append(rows[up[n]], row{at, 0, i})
	}
	var policies []config.Policy
	var order []string
	before, last := map[string]int{}, map[string]int{}
	var walk func(string)
	walk = func(folder string) {
		here := rows[folder]
		slices.SortFunc(here, func(a, b row) int {
			return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.policy, b.policy), cmp.Compare(a.n, b.n))
		})
		for _, r := range here {
			if r.policy == 1 {
				policies = append(policies, c.Policies[r.n])
				continue
			}
			n := c.Folders[r.n].Name
			order = append(order, n)
			before[n] = len(policies)
			walk(n)
			last[n] = len(policies)
		}
	}
	walk("")
	c.Policies = append(policies, twice...)
	rank := ranks(order)
	for i := range c.Folders {
		f := &c.Folders[i]
		if _, ok := rank[f.Name]; !ok {
			continue
		}
		// Not set: a folder that has policies (they place it), and the end of
		// the list.
		f.At = nil
		if at := before[f.Name]; last[f.Name] == at && at != len(c.Policies) {
			f.At = &at
		}
	}
	slices.SortStableFunc(c.Folders, func(a, b config.Folder) int {
		place := func(f config.Folder) int {
			if r, ok := rank[f.Name]; ok {
				return r
			}
			return len(order)
		}
		return cmp.Compare(place(a), place(b))
	})
}
