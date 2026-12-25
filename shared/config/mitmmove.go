package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// The list of the sites to intercept and the content rules were one for all
// connections before each policy had its own (Policy.MITM, Policy.Content).
// They still count, so that settings from before and from older apps mean what
// they did, until MoveMITM shares them out.

// TakesNothing reports whether a policy names no traffic at all: no app, no
// destination. Its MITM lines count for the connections that no policy takes,
// which go as if it were not there.
func (p *Policy) TakesNothing() bool {
	return !p.AllTraffic && len(p.Apps)+len(p.ExcludeApps)+len(p.Domains)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) == 0
}

// MovedMITM says where MoveMITM put the lines and the rules.
type MovedMITM struct {
	// Policies are the names of the policies that got some.
	Policies []string `json:"policies"`
	// Added is a new policy that takes nothing, for the connections that no
	// policy takes; "": none was needed.
	Added string `json:"added,omitempty"`
	// Waiting are those of Policies whose lines and rules are not used until the
	// person says so (Policy.MITMHeld).
	Waiting []string `json:"waiting,omitempty"`
}

// MoveMITM returns the settings with the lines of the list for all
// connections in the policies' own lists. No connection goes another way for
// it, and no site is opened that was not. Each policy gets the lines for sites
// it can take, and with them all that leave a site out or do something: it may
// take a connection by another name of the site, that of an alias. (A site
// that it takes only so is left alone then.) The whole list goes to a policy
// that takes nothing (name, when there is none yet).
//
// The content rules for all connections go to each policy that opens a site
// they may be for. Those that are for none go to a policy that takes nothing,
// where they wait for a site. c is not changed.
func (c *Config) MoveMITM(name string) (*Config, MovedMITM, error) {
	out, moved := new(Config), MovedMITM{Policies: []string{}}
	b, err := json.Marshal(c)
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		return nil, moved, err
	}
	var list []string
	for _, d := range slices.Concat(out.MITM.Domains, out.MITM.SiteRules) {
		if _, err := sitelist.Read(d); err == nil {
			list = append(list, d)
			continue
		}
		// A name that rules take in no other way, such as one of one word or
		// an address that a program gives as one, with what is below it.
		n := strings.TrimPrefix(d, "!")
		if _, err := sitelist.Read("=" + n); err == nil && n == d && !strings.Contains(n, ".") {
			list = append(list, "="+n, "**."+n)
		} else {
			list = append(list, d[:len(d)-len(n)]+`re:(^|\.)`+regexp.QuoteMeta(n)+"$")
		}
	}
	out.MITM.Domains, out.MITM.SiteRules = []string{}, nil
	rules := out.MITM.Rules
	out.MITM.Rules = nil
	if len(list)+len(rules) == 0 {
		return out, moved, nil
	}
	said := map[int]bool{}
	got := func(p *Policy) {
		if !said[p.ID] {
			said[p.ID] = true
			moved.Policies = append(moved.Policies, p.Name)
			if p.MITMHeld {
				moved.Waiting = append(moved.Waiting, p.Name)
			}
		}
	}
	does := map[string]bool{} // whether a line does something, read once
	did := func(l string) bool {
		is, known := does[l]
		if !known {
			r, err := sitelist.Read(l)
			is = err == nil && r.Action != nil
			does[l] = is
		}
		return is
	}
	add := func(p *Policy, lines []string) {
		// In front: the list for all connections did its work first. What a
		// line does may come twice, with others between, as it did.
		before, actions := split(p.MITM, did), split(lines, did)[1]
		own := make(map[string]bool, len(before[0]))
		for _, l := range before[0] {
			own[l] = true
		}
		if len(before[1]) >= len(actions) && slices.Equal(before[1][:len(actions)], actions) {
			actions = nil // moved before
		}
		// The order of the lines given stays, for the person who reads it.
		lines = slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
			return did(l) && actions == nil || own[l]
		})
		if len(lines) > 0 {
			if slices.ContainsFunc(lines, func(l string) bool { return !strings.HasPrefix(l, "!") }) && len(out.Redirects(*p)) > 0 {
				// Its redirect: rules begin to count for these sites now,
				// and another device may have made them.
				p.MITMHeld = true
			}
			p.MITM = append(lines, p.MITM...)
			got(p)
		}
	}
	rest := len(list) == 0 // whether one that takes nothing has the lines
	counts := func(p Policy) bool { return p.TakesNothing() && !p.MITMHeld && out.alwaysOn(p) }
	lined := slices.ContainsFunc(out.Policies, func(p Policy) bool { return counts(p) && sitelist.Says(out.SiteLines(p)) })
	for i := range out.Policies {
		p := &out.Policies[i]
		switch {
		case len(list) == 0:
		case !p.TakesNothing():
			add(p, out.linesFor(*p, list))
		case sitelist.Says(out.SiteLines(*p)): // the first one that is on counts
			rest = rest || counts(*p)
			add(p, list)
		case len(p.Content) > 0 && !lined && !rest && counts(*p):
			// Made for rules that waited for a site.
			rest = true
			add(p, list)
		}
	}
	placed := make([]bool, len(rules))
	give := func(p *Policy, which func(int) bool) {
		var more []ContentRule
		for i, r := range rules {
			if !which(i) {
				continue
			}
			placed[i] = true
			if !slices.ContainsFunc(p.Content, r.same) { // moved before
				more = append(more, r)
			}
		}
		if len(more) > 0 {
			p.Content = append(more, p.Content...)
			got(p)
		}
	}
	newRest := func(lines []string) *Policy {
		p := Policy{ID: 1, Name: name, Enabled: true, Action: ActionDirect, MITM: lines}
		for _, q := range out.Policies {
			p.ID = max(p.ID, q.ID+1)
		}
		out.Policies = append(out.Policies, p)
		for i := range out.Profiles {
			out.Profiles[i].Policies = append(out.Profiles[i].Policies, p.ID)
		}
		moved.Added, said[p.ID] = name, true
		return &out.Policies[len(out.Policies)-1]
	}
	if !rest {
		newRest(list)
	}
	for i := range out.Policies {
		if p := &out.Policies[i]; sitelist.Says(out.SiteLines(*p)) {
			opens := opensSites(out.SiteLines(*p))
			give(p, func(i int) bool { return rules[i].mayBeFor(opens) })
		}
	}
	if slices.Contains(placed, false) {
		var p *Policy
		if i := slices.IndexFunc(out.Policies, func(p Policy) bool { return p.TakesNothing() }); i >= 0 {
			p = &out.Policies[i]
		} else {
			p = newRest(nil)
		}
		was := slices.Clone(placed)
		give(p, func(i int) bool { return !was[i] })
	}
	for _, p := range out.Policies {
		if len(p.Content) > MaxContentRules {
			return nil, MovedMITM{}, fmt.Errorf("the policy %q would have more than %d content rules: delete some first", p.Name, MaxContentRules)
		}
	}
	return out, moved, out.Validate()
}

// mayBeFor reports whether the rule may be for a site that opens is true for.
func (r ContentRule) mayBeFor(opens func(match.Pattern) bool) bool {
	all := true // it names no site, only some to leave out
	for _, s := range r.Sites {
		if strings.HasPrefix(s, "!") {
			continue
		}
		all = false
		_, host, _ := content.SplitSite(s)
		if host == MITMAll || opens(match.Pattern{Kind: match.Suffix, Value: host}) {
			return true
		}
	}
	return all
}

// opensSites tells whether lines may open a site that a name covers, or below
// it. When that cannot be told they may.
func opensSites(lines []string) func(match.Pattern) bool {
	var names []string
	any := false
	for _, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank || l.Pattern.Negate || l.Action != nil && l.Action.Global {
			continue
		}
		n, plain := plainName(l.Pattern)
		any = any || !plain
		names = append(names, n)
	}
	return func(p match.Pattern) bool { return any || related(names, strings.ToLower(p.Value)) }
}

// related reports whether a name is one of these, or below or above one.
func related(names []string, n string) bool {
	return slices.ContainsFunc(names, func(m string) bool {
		return m == n || strings.HasSuffix(m, "."+n) || strings.HasSuffix(n, "."+m)
	})
}

// split parts lines by a question about each: no, yes.
func split(lines []string, is func(string) bool) (out [2][]string) {
	for _, l := range lines {
		i := 0
		if is(l) {
			i = 1
		}
		out[i] = append(out[i], l)
	}
	return out
}

// alwaysOn reports whether a policy is on whatever profile runs.
func (c *Config) alwaysOn(p Policy) bool {
	return p.Enabled && c.MayRun(p) && !slices.ContainsFunc(c.Profiles, func(x Profile) bool { return !x.Has(p.ID) })
}

// linesFor are the lines of a list that matter to a policy.
func (c *Config) linesFor(p Policy, list []string) (out []string) {
	takes := c.takesSites(p)
	opens := sitelist.Says(c.SiteLines(p))
	for _, line := range list {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank {
			continue
		}
		var here bool // it opens a site that the policy takes
		if !l.Pattern.Negate && (l.Action == nil || !l.Action.Global) {
			here = takes(l.Pattern)
		}
		if here || l.Pattern.Negate || l.Action != nil {
			out = append(out, line)
		}
		opens = opens || here
	}
	if !opens {
		return nil
	}
	return out
}

// takesSites tells whether a policy may take some site that a line has. When
// that cannot be told it may.
func (c *Config) takesSites(p Policy) func(match.Pattern) bool {
	any := func(match.Pattern) bool { return true }
	domains, asns, cidrs := c.Rules(p)
	domains, scoped, _ := SplitAppSites(domains)
	for _, s := range scoped {
		if s.Domain == "" {
			return any
		}
		domains = append(domains, s.Domain)
	}
	if p.AllTraffic || len(p.Apps) > 0 || len(asns)+len(cidrs) > 0 {
		return any
	}
	var names []string
	for _, d := range domains {
		r, err := match.Parse(d)
		switch n, plain := plainName(r); {
		case err != nil:
			return any
		case r.Negate || r.Drop:
		case !plain:
			return any
		default:
			names = append(names, n)
		}
	}
	return func(line match.Pattern) bool {
		n, plain := plainName(line)
		if !plain {
			return len(names) > 0
		}
		return related(names, n)
	}
}

// plainName is the name of a rule for a name, alone or with what is below.
func plainName(p match.Pattern) (string, bool) {
	switch p.Kind {
	case match.Suffix, match.Exact, match.Subdomains:
		return strings.ToLower(p.Value), p.Value != ""
	}
	return "", false
}
