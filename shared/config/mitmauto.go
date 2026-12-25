package config

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// Sites that need interception (Policy.MITMAuto): a redirect: rule shows
// another site under the old one's name, for which that one has no
// certificate. With interception the browser gets Snake's own.

// NeedSite is a site of a policy that needs interception.
type NeedSite struct {
	Rule string `json:"rule"` // the policy's rule that needs it, as written
	Site string `json:"site"` // what the rule is about; "" when it cannot be read
	// State is one of the Need constants.
	State string `json:"state"`
}

const (
	NeedListed  = "listed"   // intercepted: a line of the policy names it
	NeedAuto    = "auto"     // intercepted by itself (Policy.MITMAuto)
	NeedLines   = "needed"   // not intercepted: nothing names it
	NeedLeftOut = "left_out" // not intercepted: a line with ! leaves it out
	NeedAddress = "address"  // not intercepted: sites are opened by their names
	NeedHeld    = "held"     // it would be, but the lines wait (Policy.MITMHeld)
	NeedOff     = "off"      // it would be, but interception is switched off
)

// needLine is what a rule of a policy needs intercepted: the line that opens
// it, "" when none can. ok is false for a rule that needs nothing.
func needLine(rule string) (site, line string, ok bool) {
	s := rule
	if IsAppSite(s) {
		at, err := AppSiteRule(s)
		if err != nil {
			return "", "", false
		}
		s = s[at:]
	}
	if !match.IsRedirect(s) {
		return "", "", false
	}
	p, err := match.Parse(s)
	if err != nil || p.Browser {
		return "", "", false // it leads nowhere
	}
	site, _, _ = match.CutRedirect(match.Normalize(s))
	if p.Kind == match.CIDR {
		return site, "", true
	}
	if l, err := sitelist.Read(site); err != nil || l.Blank || l.Action != nil || l.Pattern.Negate {
		return site, "", true
	}
	return site, site, true
}

// needRules are the redirect: rules of p in use, each once.
func (c *Config) needRules(p Policy) []string {
	domains, _, _ := c.Rules(p)
	var out []string
	seen := map[string]bool{}
	for _, l := range domains {
		if redirects.MatchString(l) && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// autoLines are the lines for sites that p has by itself.
func (c *Config) autoLines(p Policy) []string {
	if !p.MITMAuto {
		return nil
	}
	var out []string
	var n sitelist.Limits
	for _, r := range c.needRules(p) {
		if _, line, _ := needLine(r); line != "" && !slices.Contains(out, line) {
			if _, err := n.Read(line); err == nil {
				out = append(out, line)
			}
		}
	}
	return out
}

// MITMNeeds are the sites of a policy that need interception, and whether
// they are intercepted. p need not be saved.
func (c *Config) MITMNeeds(p Policy) []NeedSite {
	out := []NeedSite{}
	own := p
	own.MITMAuto = false
	lines := c.SiteLines(own)
	list := sitelist.Compile(nil, lines)
	for _, r := range c.needRules(p) {
		site, line, ok := needLine(r)
		if !ok {
			continue
		}
		s := NeedSite{Rule: r, Site: site, State: NeedAddress}
		if line != "" {
			l, _ := sitelist.Read(line)
			var in bool
			if s.State, in = needState(list, lines, l.Pattern); !in && p.MITMAuto && s.State == NeedLines {
				s.State, in = NeedAuto, true
			}
			switch {
			case !in:
			case p.MITMHeld:
				s.State = NeedHeld
			case !c.MITM.On:
				s.State = NeedOff
			}
		}
		out = append(out, s)
	}
	return out
}

// needState is what the lines of a list say about a pattern as a whole.
func needState(list *sitelist.List, lines []string, p match.Pattern) (state string, in bool) {
	var names []string
	switch p.Kind {
	case match.Exact:
		names = []string{p.Value}
	case match.Suffix:
		names = []string{p.Value, "www." + p.Value}
	case match.Subdomains:
		names = []string{"www." + p.Value}
	}
	if len(names) > 0 {
		if slices.ContainsFunc(names, list.Excludes) {
			return NeedLeftOut, false
		}
		if !slices.ContainsFunc(names, func(n string) bool { return !list.Covers(n) }) {
			return NeedListed, true
		}
		return NeedLines, false
	}
	// Whether one pattern has all of another's names is not told: only the
	// same one, and every site.
	for _, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank || l.Action != nil && l.Action.Global || l.Pattern.Negate && !same(l.Pattern, p) {
			continue
		}
		switch every := l.Pattern.Kind == match.Glob && strings.Trim(l.Pattern.Value, "*") == ""; {
		case l.Pattern.Negate:
			return NeedLeftOut, false
		case every || same(l.Pattern, p):
			state, in = NeedListed, true
		}
	}
	if !in {
		return NeedLines, false
	}
	return state, in
}

func same(a, b match.Pattern) bool { return a.Kind == b.Kind && a.Value == b.Value }
