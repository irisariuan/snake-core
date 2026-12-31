package config

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// A person can keep things of the settings on one of their devices: the apps
// that keep the devices the same leave them out (OnlyHere of a Policy, Folder,
// RuleList, MITMList, Extension, Profile and Exit, and what is in such a
// folder). Nothing here changes how connections go. The mark is with the thing
// itself, so that nothing that loses an app's own files gives it away.

// RulesHere names rules of a policy that are only this device's: each is in
// the policy's own list of the same name too, which is what counts. A rule for
// sites that has several lines is one text here, with "\n" between them.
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

// tidyHere forgets rules that the policy does not have any more.
func (p *Policy) tidyHere() {
	p.markHere(p.RulesHere, nil, nil)
}

// markHere marks the rules that are in h. With was, the policy as it was before
// a program that does not know the marks changed it, the new ones count too:
// all of a list where a marked one is gone, as it can be the same rule, edited,
// and those that were only here in any policy (all).
func (p *Policy) markHere(h *RulesHere, was *Policy, all *RulesHere) {
	p.RulesHere = nil
	if h == nil && all == nil {
		return
	}
	var none RulesHere
	if h == nil {
		h = &none
	}
	if all == nil {
		all = &none
	}
	old := was
	if was == nil {
		old = p
	}
	n := &RulesHere{
		Domains: marked(h.Domains, all.Domains, siteRules(p.Domains), siteRules(old.Domains)),
		ASNs:    marked(h.ASNs, all.ASNs, p.ASNs, old.ASNs),
		CIDRs:   marked(h.CIDRs, all.CIDRs, p.CIDRs, old.CIDRs),
		Apps:    marked(h.Apps, all.Apps, p.Apps, old.Apps), ExcludeApps: marked(h.ExcludeApps, all.ExcludeApps, p.ExcludeApps, old.ExcludeApps),
		// Validate trims the lines.
		MITM: marked(trimmed(h.MITM), trimmed(all.MITM), trimmed(p.MITM), trimmed(old.MITM)),
	}
	if IsHiss(p.Domains) {
		n.Domains = h.Domains // checkHiss says what to do about them
	}
	if IsHiss(p.MITM) {
		n.MITM = h.MITM // checkMITMVersion does
	}
	if !n.empty() {
		p.RulesHere = n
	}
}

func (r *RulesHere) add(o *RulesHere) {
	r.Domains, r.ASNs, r.CIDRs = append(r.Domains, o.Domains...), append(r.ASNs, o.ASNs...), append(r.CIDRs, o.CIDRs...)
	r.Apps, r.ExcludeApps, r.MITM = append(r.Apps, o.Apps...), append(r.ExcludeApps, o.ExcludeApps...), append(r.MITM, o.MITM...)
}

func trimmed(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.TrimSpace(l)
	}
	return out
}

// siteRules joins the lines of a rule that has several.
func siteRules(lines []string) []string {
	if IsHiss(lines) {
		return nil // they count together (checkHiss)
	}
	var out []string
	for _, l := range match.Group(lines) {
		out = append(out, l.Text)
	}
	return out
}

// marked is which rules of now have a mark, once each.
func marked[T comparable](marks, anywhere, now, was []T) []T {
	if len(marks) == 0 && len(anywhere) == 0 {
		return nil
	}
	set := func(list []T) map[T]bool {
		m := make(map[T]bool, len(list))
		for _, v := range list {
			m[v] = true
		}
		return m
	}
	on, moved, has, had := set(marks), set(anywhere), set(now), set(was)
	edited := slices.ContainsFunc(marks, func(v T) bool { return had[v] && !has[v] })
	var out []T
	for _, v := range now {
		if on[v] || !had[v] && (edited || moved[v]) {
			out = append(out, v)
			// Once is enough.
			on[v], had[v] = false, true
		}
	}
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
	all := &RulesHere{}
	for i := range was.Policies {
		p := &was.Policies[i]
		before[p.ID] = p
		if was.isOnlyHere(p) {
			all.add(&RulesHere{Domains: siteRules(p.Domains), ASNs: p.ASNs, CIDRs: p.CIDRs, Apps: p.Apps, ExcludeApps: p.ExcludeApps, MITM: p.MITM})
		} else if p.RulesHere != nil {
			all.add(p.RulesHere)
		}
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		old := before[p.ID]
		if p.From != nil {
			continue
		}
		if old == nil {
			p.markHere(nil, &Policy{}, all)
			continue
		}
		p.OnlyHere = p.OnlyHere || was.isOnlyHere(old)
		p.markHere(old.RulesHere, old, all)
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
