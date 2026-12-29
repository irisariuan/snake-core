package config

import (
	"slices"
)

// A person can keep things of the settings on one of their devices: the apps
// that keep the devices the same leave them out (OnlyHere of a Policy, Folder,
// RuleList, MITMList, Extension, Profile and Exit, and what is in such a
// folder). Nothing here changes how connections go. The mark is with the thing
// itself, so that nothing that loses an app's own files gives it away.

// RulesHere names lines of a policy that are only this device's: each is in
// the policy's own list of the same name too, which is what counts.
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
	if p.RulesHere == nil {
		return
	}
	h := &RulesHere{
		Domains: both(p.RulesHere.Domains, p.Domains), ASNs: both(p.RulesHere.ASNs, p.ASNs), CIDRs: both(p.RulesHere.CIDRs, p.CIDRs),
		Apps: both(p.RulesHere.Apps, p.Apps), ExcludeApps: both(p.RulesHere.ExcludeApps, p.ExcludeApps), MITM: both(p.RulesHere.MITM, p.MITM),
	}
	if h.empty() {
		h = nil
	}
	p.RulesHere = h
}

// both is what of list is in all, once each.
func both[T comparable](list, all []T) []T {
	var out []T
	for _, v := range list {
		if slices.Contains(all, v) && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// KeepOnlyHere is for settings that a program sent over the settings was. One
// that knows these marks says so (OnlyHereKnown), and is taken at its word. The
// others send none, and what is only here stays so.
func (c *Config) KeepOnlyHere(was *Config) {
	known := c.OnlyHereKnown
	c.OnlyHereKnown = false
	if known || was == nil {
		return
	}
	keep(c.Policies, was.Policies, func(p *Policy) (int, *bool) { return p.ID, &p.OnlyHere })
	keep(c.Folders, was.Folders, func(f *Folder) (string, *bool) { return f.Name, &f.OnlyHere })
	keep(c.RuleLists, was.RuleLists, func(l *RuleList) (string, *bool) { return l.Name, &l.OnlyHere })
	keep(c.MITMLists, was.MITMLists, func(l *MITMList) (string, *bool) { return l.Name, &l.OnlyHere })
	keep(c.Extensions, was.Extensions, func(x *Extension) (string, *bool) { return x.Name, &x.OnlyHere })
	keep(c.Profiles, was.Profiles, func(p *Profile) (int, *bool) { return p.ID, &p.OnlyHere })
	keep(c.Exits, was.Exits, func(e *Exit) (string, *bool) { return e.ID, &e.OnlyHere })
	for i := range c.Policies {
		p := &c.Policies[i]
		if j := slices.IndexFunc(was.Policies, func(o Policy) bool { return o.ID == p.ID }); j >= 0 && p.RulesHere == nil {
			p.RulesHere = was.Policies[j].RulesHere
		}
	}
	// A folder that got another name took its policies along.
	for _, f := range was.Folders {
		if !f.OnlyHere || slices.ContainsFunc(c.Folders, func(n Folder) bool { return n.Name == f.Name }) {
			continue
		}
		for i := range c.Policies {
			p := &c.Policies[i]
			if slices.ContainsFunc(was.Policies, func(o Policy) bool { return o.ID == p.ID && o.Folder == f.Name }) {
				p.OnlyHere = true
			}
		}
	}
}

// keep marks what of list had the mark in was. get gives a thing's key and mark.
func keep[T any, K comparable](list, was []T, get func(*T) (K, *bool)) {
	marked := map[K]bool{}
	for i := range was {
		if k, m := get(&was[i]); *m {
			marked[k] = true
		}
	}
	for i := range list {
		if k, m := get(&list[i]); marked[k] {
			*m = true
		}
	}
}
