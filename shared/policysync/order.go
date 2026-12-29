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

// tree is which folder is in which, as the apps show them (SnakeKit's
// PolicyTree). Folders go by their place in the list; of two with one name the
// first counts.
type tree struct {
	names map[string]int
	at    []*int  // where one without policies is
	in    [][]int // each folder and those that it is in, innermost first
}

func treeOf(folders []config.Folder) *tree {
	t := &tree{names: map[string]int{}, in: make([][]int, len(folders)), at: make([]*int, len(folders))}
	for i, f := range folders {
		if _, ok := t.names[f.Name]; !ok && f.Name != "" {
			t.names[f.Name] = i
		}
		t.at[i] = f.At
	}
	up := make([]int, len(folders))
	for i, f := range folders {
		if up[i] = t.place(f.Parent); up[i] == i {
			up[i] = -1
		}
	}
	chain := func(i int) (out []int, ok bool) {
		for ; i >= 0; i = up[i] {
			if slices.Contains(out, i) {
				return out, false
			}
			out = append(out, i)
		}
		return out, true
	}
	// A folder in a loop of folders, or below one, shows at the top level.
	for i := range folders {
		if _, ok := chain(i); !ok {
			up[i] = -1
		}
	}
	for i := range folders {
		t.in[i], _ = chain(i)
	}
	return t
}

// place is the folder with the name; -1: there is none.
func (t *tree) place(name string) int {
	if i, ok := t.names[name]; ok {
		return i
	}
	return -1
}

type shown struct {
	policies, folders []int // from top to bottom
	first, last       []int // how many policies are above each folder, and with those in it
}

// show is the list with the policies, each in its folder (-1: none), and with
// the folders' policies next to each other.
func (t *tree) show(policies []int) shown {
	total := len(policies)
	s := shown{policies: make([]int, 0, total), first: make([]int, len(t.in)), last: make([]int, len(t.in))}
	place := make([]int, len(t.in))
	for i := range place {
		place[i] = -1
	}
	for i, f := range policies {
		if f >= 0 {
			for _, f := range t.in[f] {
				if place[f] >= 0 {
					break
				}
				place[f] = i
			}
		}
	}
	// A folder goes before a policy at the same place.
	type row struct{ at, policy, n int }
	rows := make([][]row, len(t.in)+1)
	for f, in := range t.in {
		if at := t.at[f]; place[f] < 0 && at != nil {
			place[f] = min(max(*at, 0), total)
		} else if place[f] < 0 {
			place[f] = total
		}
		up := 0
		if len(in) > 1 {
			up = in[1] + 1
		}
		rows[up] = append(rows[up], row{place[f], 0, f})
	}
	for i, f := range policies {
		rows[f+1] = append(rows[f+1], row{i, 1, i})
	}
	var walk func(int)
	walk = func(folder int) {
		here := rows[folder+1]
		slices.SortFunc(here, func(a, b row) int {
			return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.policy, b.policy), cmp.Compare(a.n, b.n))
		})
		for _, r := range here {
			if r.policy == 1 {
				s.policies = append(s.policies, r.n)
				continue
			}
			s.folders = append(s.folders, r.n)
			s.first[r.n] = len(s.policies)
			walk(r.n)
			s.last[r.n] = len(s.policies)
		}
	}
	walk(-1)
	return s
}

// groupFolders keeps each folder's policies (and folders) next to each other,
// and places the folders with no policies. The sync of a device's settings,
// which comes next, needs it.
func groupFolders(c *config.Config) {
	t := treeOf(c.Folders)
	// Of two policies with one id the second stays at the end.
	ids := map[int]bool{}
	var all, twice []config.Policy
	var in []int
	for _, p := range c.Policies {
		if ids[p.ID] {
			twice = append(twice, p)
			continue
		}
		ids[p.ID] = true
		all, in = append(all, p), append(in, t.place(p.Folder))
	}
	s := t.show(in)
	c.Policies = make([]config.Policy, 0, len(c.Policies))
	for _, i := range s.policies {
		c.Policies = append(c.Policies, all[i])
	}
	c.Policies = append(c.Policies, twice...)
	folders := make([]config.Folder, 0, len(c.Folders))
	for _, i := range s.folders {
		f := c.Folders[i]
		// Not set: a folder that has policies (they place it), and the end of
		// the list.
		f.At = nil
		if at := s.first[i]; s.last[i] == at && at != len(c.Policies) {
			f.At = &at
		}
		folders = append(folders, f)
	}
	c.Folders = folders
}
