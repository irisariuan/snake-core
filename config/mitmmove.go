package config

import (
	"encoding/json"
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
}

// MoveMITM returns the settings with the lines of the list for all
// connections in the policies' own lists. No connection goes another way for
// it, and no site is opened that was not: each policy gets the lines for sites
// it can take, with what the list leaves out there, and the whole list goes to
// a policy that takes nothing (name, when there is none yet). A policy may
// take a site under another name only, that of an alias: the site is left
// alone then. c is not changed.
func (c *Config) MoveMITM(name string) (*Config, MovedMITM, error) {
	out, moved := new(Config), MovedMITM{Policies: []string{}}
	b, err := json.Marshal(c)
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		return nil, moved, err
	}
	list := slices.Concat(out.MITM.Domains, out.MITM.SiteRules)
	out.MITM.Domains, out.MITM.SiteRules = []string{}, nil
	if len(list) == 0 {
		return out, moved, nil
	}
	add := func(p *Policy, lines []string) {
		n := len(p.MITM)
		for _, l := range lines {
			if !slices.Contains(p.MITM, l) {
				p.MITM = append(p.MITM, l)
			}
		}
		if len(p.MITM) > n {
			moved.Policies = append(moved.Policies, p.Name)
		}
	}
	rest := false
	for i := range out.Policies {
		p := &out.Policies[i]
		switch {
		case !p.TakesNothing():
			add(p, out.linesFor(*p, list))
		case len(p.MITM) > 0 && !p.MITMHeld && out.alwaysOn(*p) && !rest:
			rest = true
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

// alwaysOn reports whether a policy is on whatever profile runs.
func (c *Config) alwaysOn(p Policy) bool {
	return p.Enabled && c.MayRun(p) && !slices.ContainsFunc(c.Profiles, func(x Profile) bool { return !x.Has(p.ID) })
}

// linesFor are the lines of a list that matter to a policy.
func (c *Config) linesFor(p Policy, list []string) (out []string) {
	takes := c.takesSites(p)
	var others []bool // the lines that open nothing themselves
	opens := len(p.MITM) > 0
	for _, line := range list {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank {
			continue
		}
		other := l.Action != nil && l.Action.Global || l.Action == nil && l.Pattern.Negate
		if l.Action == nil || !l.Action.Global {
			if !takes(l.Pattern) {
				continue
			}
		}
		out, others = append(out, line), append(others, other)
		opens = opens || !other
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
