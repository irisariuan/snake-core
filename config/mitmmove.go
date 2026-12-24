package config

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// The list of the sites to intercept was one for all connections before each
// policy had its own (Policy.MITM). It still counts, so that settings from
// before and from older apps mean what they did, until MoveMITM shares it
// out.

// TakesNothing reports whether a policy names no traffic at all: no app, no
// destination. Its MITM lines count for the connections that no policy takes,
// which go as if it were not there.
func (p *Policy) TakesNothing() bool {
	return !p.AllTraffic && len(p.Apps)+len(p.ExcludeApps)+len(p.Domains)+len(p.ASNs)+len(p.CIDRs)+len(p.Lists) == 0
}

// MovedMITM says where MoveMITM put the lines.
type MovedMITM struct {
	// Policies are the names of the policies that got some.
	Policies []string `json:"policies"`
	// Added is a new policy that takes nothing, for the connections that no
	// policy takes; "": one was there.
	Added string `json:"added,omitempty"`
	// Waiting are those of Policies whose lines are not used until the
	// person says so (Policy.MITMHeld).
	Waiting []string `json:"waiting,omitempty"`
}

// MoveMITM returns the settings with the lines of the list for all
// connections in the policies' own lists. No connection goes another way for
// it, and no site is opened that was not. Each policy gets the lines for sites
// it can take, and with them all that leave a site out or do something: it may
// take a connection by another name of the site, that of an alias. (A site
// that it takes only so is left alone then.) The whole list goes to a policy
// that takes nothing (name, when there is none yet). c is not changed.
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
	if len(list) == 0 {
		return out, moved, nil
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
			moved.Policies = append(moved.Policies, p.Name)
			if p.MITMHeld {
				moved.Waiting = append(moved.Waiting, p.Name)
			}
		}
	}
	rest := false
	for i := range out.Policies {
		p := &out.Policies[i]
		switch {
		case !p.TakesNothing():
			add(p, out.linesFor(*p, list))
		case len(p.MITM) > 0: // the first one that is on counts
			rest = rest || !p.MITMHeld && out.alwaysOn(*p)
			add(p, list)
		}
	}
	if !rest {
		p := Policy{ID: 1, Name: name, Enabled: true, Action: ActionDirect, MITM: list}
		for _, q := range out.Policies {
			p.ID = max(p.ID, q.ID+1)
		}
		out.Policies = append(out.Policies, p)
		for i := range out.Profiles {
			out.Profiles[i].Policies = append(out.Profiles[i].Policies, p.ID)
		}
		moved.Added = name
	}
	return out, moved, out.Validate()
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
	opens := len(p.MITM) > 0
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
		return slices.ContainsFunc(names, func(m string) bool {
			return m == n || strings.HasSuffix(m, "."+n) || strings.HasSuffix(n, "."+m)
		})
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
