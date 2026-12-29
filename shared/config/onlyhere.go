package config

import (
	"slices"
	"strings"
)

// A person can keep things of the settings on one of their devices: the apps
// that keep the devices the same leave them out (OnlyHere of a Policy, Folder,
// RuleList, MITMList, Extension, Profile and Exit, and what is in such a
// folder). Nothing here changes how connections go. The mark is with the thing
// itself, so that nothing that loses an app's own files gives it away.

// RulesHere names lines of a policy that are only this device's: each is in
// the policy's own list of the same name too, which is what counts. They are in
// the order they have there, and a line that is there twice can be here twice:
// a rule can have several lines, and lines such as ")" come again. The app puts
// them behind the others, and those of MITM before them.
type RulesHere struct {
	Domains     []string `json:"domains,omitempty"`
	ASNs        []int    `json:"asns,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
	Apps        []string `json:"apps,omitempty"`
	ExcludeApps []string `json:"exclude_apps,omitempty"`
	MITM        []string `json:"mitm,omitempty"`
}

func (r *RulesHere) empty() bool {
	return len(r.Domains)+len(r.ASNs)+len(r.CIDRs)+len(r.Apps)+len(r.ExcludeApps)+len(r.MITM) == 0
}

// tidyHere forgets lines that the policy does not have any more.
func (p *Policy) tidyHere() {
	p.markHere(p.RulesHere, nil)
}

// markHere marks the lines that were marked as h in the policy was (nil: as it
// is now). Where one of them is gone, what is new in that list is marked: it
// can be the same line, edited.
func (p *Policy) markHere(h *RulesHere, was *Policy) {
	p.RulesHere = nil
	if h == nil {
		return
	}
	old := &Policy{}
	if was != nil {
		old = was
	}
	trim := func(lines []string) []string {
		out := make([]string, len(lines))
		for i, l := range lines {
			out[i] = strings.TrimSpace(l)
		}
		return out
	}
	n := &RulesHere{
		Domains: marked(h.Domains, p.Domains, old.Domains, was != nil),
		ASNs:    marked(h.ASNs, p.ASNs, old.ASNs, was != nil), CIDRs: marked(h.CIDRs, p.CIDRs, old.CIDRs, was != nil),
		Apps: marked(h.Apps, p.Apps, old.Apps, was != nil), ExcludeApps: marked(h.ExcludeApps, p.ExcludeApps, old.ExcludeApps, was != nil),
		// These come first, and Validate trims them.
		MITM: backwards(marked(backwards(trim(h.MITM)), backwards(trim(p.MITM)), backwards(trim(old.MITM)), was != nil)),
	}
	if !n.empty() {
		p.RulesHere = n
	}
}

func backwards[T any](list []T) []T {
	list = slices.Clone(list)
	slices.Reverse(list)
	return list
}

// marked is what of all is marked, in its order.
func marked[T comparable](marks, all, was []T, edited bool) []T {
	if len(marks) == 0 {
		return nil
	}
	at := places(marks, all)
	if edited && len(at) < len(places(marks, was)) {
		known := map[int]bool{}
		for _, i := range places(was, all) {
			known[i] = true
		}
		for _, i := range at {
			known[i] = false
		}
		at = at[:0]
		for i := range all {
			if !known[i] {
				at = append(at, i)
			}
		}
	}
	var out []T
	for _, i := range at {
		out = append(out, all[i])
	}
	return out
}

// places are the indexes in all of the lines of list, in order: the last ones
// that are in list's order, else any.
func places[T comparable](list, all []T) []int {
	free := map[T][]int{}
	for i, v := range all {
		free[v] = append(free[v], i)
	}
	var out []int
	end := len(all)
	for _, v := range slices.Backward(list) {
		at := free[v]
		if len(at) == 0 {
			continue
		}
		k, _ := slices.BinarySearch(at, end)
		if k == 0 {
			k = len(at)
		} else {
			end = at[k-1]
		}
		out = append(out, at[k-1])
		free[v] = slices.Delete(at, k-1, k)
	}
	slices.Sort(out)
	return out
}

// isOnlyHere reports whether the policy is kept on this device, by its own mark
// or a folder's.
func (c *Config) isOnlyHere(p *Policy) bool {
	return p.From == nil && (p.OnlyHere || c.folderOnlyHere(p.Folder))
}

func (c *Config) folderOnlyHere(name string) bool {
	return slices.ContainsFunc(c.folderChain(name), func(f Folder) bool { return f.OnlyHere && f.From == nil })
}

// KeepOnlyHere is for settings that a program sent over the settings was, after
// KeepExits. One that knows these marks says so (OnlyHereKnown), and is taken at
// its word. For the others, what is only here stays so, also when it got
// another name or place: in doubt a thing is kept here.
func (c *Config) KeepOnlyHere(was *Config) {
	known := c.OnlyHereKnown
	c.OnlyHereKnown = false
	if known || was == nil {
		return
	}
	keep(c.RuleLists, was.RuleLists, true, func(l *RuleList) (string, bool, *bool) { return l.Name, l.From == nil, &l.OnlyHere })
	keep(c.MITMLists, was.MITMLists, true, func(l *MITMList) (string, bool, *bool) { return l.Name, true, &l.OnlyHere })
	keep(c.Extensions, was.Extensions, true, func(x *Extension) (string, bool, *bool) { return x.Name, x.From == nil, &x.OnlyHere })
	keep(c.Profiles, was.Profiles, false, func(p *Profile) (int, bool, *bool) { return p.ID, p.From == nil, &p.OnlyHere })
	keep(c.Exits, was.Exits, false, func(e *Exit) (string, bool, *bool) { return e.ID, true, &e.OnlyHere })
	// With a folder goes all that is in it.
	folders := slices.Clone(was.Folders)
	for i := range folders {
		folders[i].OnlyHere = was.folderOnlyHere(folders[i].Name)
	}
	keep(c.Folders, folders, true, func(f *Folder) (string, bool, *bool) { return f.Name, f.From == nil, &f.OnlyHere })

	private := map[string]bool{}
	for _, e := range was.Exits {
		private[e.ID] = e.OnlyHere
	}
	before := make(map[int]*Policy, len(was.Policies))
	for i := range was.Policies {
		before[was.Policies[i].ID] = &was.Policies[i]
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		old := before[p.ID]
		if old == nil || p.From != nil {
			continue
		}
		p.OnlyHere = p.OnlyHere || was.isOnlyHere(old)
		p.markHere(old.RulesHere, old)
		if p.Exit != "" {
			continue
		}
		// It gets an exit made of what it says now (makeExits).
		if private[old.Exit] || slices.ContainsFunc(was.Profiles, func(x Profile) bool { return private[x.Exits[p.ID]] }) {
			if c.exitsHere == nil {
				c.exitsHere = map[int]bool{}
			}
			c.exitsHere[p.ID] = true
		}
	}
}

// keep marks what of list had the mark in was. get gives a thing's key, whether
// it is the person's own, and its mark. Where one is gone and keys are names,
// the ones with new names are marked.
func keep[T any, K comparable](list, was []T, names bool, get func(*T) (K, bool, *bool)) {
	marks := make(map[K]bool, len(was))
	gone := map[K]bool{}
	for i := range was {
		k, own, m := get(&was[i])
		marks[k] = own && *m
		if marks[k] {
			gone[k] = true
		}
	}
	for i := range list {
		k, _, _ := get(&list[i])
		delete(gone, k)
	}
	for i := range list {
		k, own, m := get(&list[i])
		on, old := marks[k]
		// The list can be the one in use: it is written to only for a change.
		if own && !*m && (on || !old && names && len(gone) > 0) {
			*m = true
		}
	}
}
