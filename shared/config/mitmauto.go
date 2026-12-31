package config

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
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
	site, line, address, ok := ledLine(rule)
	if !ok || address {
		return "", "", false // the server there is asked for the old name
	}
	return site, line, true
}

// ledLine is what a rule of a policy leads elsewhere, and the line that names
// it, "" when none can. address: it leads to one. ok is false for a rule that
// leads nothing.
func ledLine(rule string) (site, line string, address, ok bool) {
	s := rule
	if IsAppSite(s) {
		at, err := AppSiteRule(s)
		if err != nil {
			return "", "", false, false
		}
		s = s[at:]
	}
	if !match.IsRedirect(s) {
		return "", "", false, false
	}
	p, err := match.Parse(s)
	if err != nil || p.Browser {
		return "", "", false, false // it leads nowhere
	}
	site, to, _ := match.CutRedirect(match.Normalize(s))
	_, err = netip.ParseAddr(to)
	address = err == nil
	if p.Kind == match.CIDR {
		return site, "", address, true
	}
	if l, err := sitelist.Read(site); err != nil || l.Blank || l.Action != nil || l.Pattern.Negate {
		return site, "", address, true
	}
	if site == sitelist.All {
		return site, "**", address, true
	}
	return site, site, address, true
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

// Led is the number that a policy goes by in Intercepts for the connections
// that its redirect: rules lead elsewhere. The lines that it has by itself
// (Policy.MITMAuto) count for those alone: a rule can be for some of its
// connections only, such as those of one app.
func Led(policy int) int { return -policy }

// LedLines are the lines for sites that count for the connections that a
// policy's redirect: rules lead elsewhere: its own, then one for each site of
// such a rule. What a list has no more room for is left out.
func LedLines(own, rules []string) []string {
	var n sitelist.Limits
	for _, l := range own {
		n.Read(l)
	}
	out := slices.Clone(own)
	seen := map[string]bool{}
	for _, r := range rules {
		_, line, _ := needLine(r)
		if line == "" || seen[line] {
			continue
		}
		if len(out) >= sitelist.Max {
			break
		}
		seen[line] = true
		if _, err := n.Read(line); err == nil {
			out = append(out, line)
		}
	}
	return out
}

// ledLines is that of p; nil when it has none by itself.
func (c *Config) ledLines(p Policy) []string {
	if !p.MITMAuto {
		return nil
	}
	own := c.SiteLines(p)
	if out := LedLines(own, c.needRules(p)); len(out) > len(own) {
		return out
	}
	return nil
}

// needsMax is how many rules are told about: each is compiled.
const needsMax = 1000

// MITMNeeds are the sites of a policy that need interception, and whether
// they are intercepted. p need not be saved: an error is a line of it that could
// not be, or lines that are too much work.
func (c *Config) MITMNeeds(p Policy) ([]NeedSite, error) {
	if p.inHiss() {
		return c.hissNeeds(p)
	}
	cost := 0
	spend := func(line string) bool { // before it is compiled
		n := sitelist.Cost(line, mitmListCost)
		if cost+n > mitmListCost {
			return false
		}
		cost += n
		return true
	}
	for _, l := range p.MITM {
		if !spend(l) {
			return nil, errMITMCost
		}
	}
	if _, err := siteLines(p.MITM); err != nil {
		return nil, err
	}
	var lists []string
	for _, l := range c.MITMLists { // each once, however often it is named
		if slices.Contains(p.MITMLists, l.Name) {
			lists = append(lists, l.Name)
		}
	}
	p.MITMLists, lists = lists, nil
	for _, l := range c.RuleLists {
		if slices.Contains(p.Lists, l.Name) {
			lists = append(lists, l.Name)
		}
	}
	p.Lists = lists
	lines := c.SiteLines(p)
	rules := c.needRules(p)
	var read []string
	for _, r := range rules[:min(len(rules), needsMax)] {
		site := strings.TrimSpace(r)
		if IsAppSite(site) {
			at, err := AppSiteRule(site)
			if err != nil {
				continue
			}
			site = site[at:]
		}
		site, _, _ = match.CutRedirect(site)
		if spend(site) { // else nothing is told of it
			read = append(read, r)
		}
	}
	out := Needs(lines, read, p.MITMAuto, p.MITMHeld, c.MITM.On)
	if p.MITMAgreed == nil || !p.MITMHeld {
		return out, nil
	}
	for _, l := range p.MITMAgreed.Lines {
		if !slices.Contains(lines, l) && !spend(l) {
			return out, nil // too much work: what the new ones say is told
		}
	}
	if p.MITMAgreed = p.agreed(); p.MITMAgreed == nil {
		return out, nil
	}
	// The ones agreed to before decide until then.
	_, led := c.agreedLines(p)
	if led == nil {
		led = c.LinesInUse(p)
	}
	now := map[string]string{}
	for _, s := range Needs(p.MITMAgreed.Lines, read, p.MITMAgreed.Auto, false, c.MITM.On) {
		now[s.Rule] = s.State
	}
	used := readNeeds(led, read)
	for i, s := range out {
		l, err := sitelist.Read(s.Site)
		if err != nil || s.State == NeedAddress || used.of(l.Pattern) != NeedListed {
			continue
		}
		out[i].State = now[s.Rule]
	}
	return out, nil
}

// Needs is MITMNeeds for a policy with these lines and rules. The lines must
// be valid. auto: the sites are opened by themselves; held: nothing is used
// before the person agrees; on: interception is.
func Needs(lines, rules []string, auto, held, on bool) []NeedSite {
	out := []NeedSite{}
	said := readNeeds(lines, rules)
	made := map[string]bool{}
	if auto {
		for _, l := range LedLines(lines, rules)[len(lines):] {
			made[l] = true
		}
	}
	for _, r := range rules {
		site, line, ok := needLine(r)
		if !ok {
			continue
		}
		s := NeedSite{Rule: r, Site: site, State: NeedAddress}
		if line != "" {
			l, _ := sitelist.Read(line)
			if s.State = said.of(l.Pattern); s.State == NeedLines && made[line] {
				s.State = NeedAuto
			}
			switch {
			case s.State != NeedListed && s.State != NeedAuto:
			case held:
				s.State = NeedHeld
			case !on:
				s.State = NeedOff
			}
		}
		out = append(out, s)
	}
	return out
}

// needs is what the lines of a list say about patterns.
type needs struct {
	list    *sitelist.List
	in, out map[needKey]bool // each pattern of its lines
	all     bool             // a line is every site
	named   bool             // a line is every site of the rules
}

type needKey struct {
	kind  match.Kind
	value string
}

// readNeeds reads the lines. rules are those asked about: "*" opens the sites of
// them all.
func readNeeds(lines, rules []string) needs {
	n := needs{list: sitelist.CompileFor(lines, rules), in: map[needKey]bool{}, out: map[needKey]bool{}}
	for _, line := range lines {
		l, err := sitelist.Read(line)
		if err != nil || l.Blank || l.Action != nil && l.Action.Global {
			continue
		}
		if l.Named {
			n.named = true
			continue
		}
		for _, p := range l.Pattern.Alternatives() {
			k := needKey{p.Kind, p.Value}
			if l.Pattern.Negate {
				n.out[k] = true
				continue
			}
			n.in[k] = true
			n.all = n.all || k.kind == match.Glob && strings.Trim(k.value, "*") == ""
		}
	}
	return n
}

// of is what they say about a pattern as a whole.
func (n needs) of(p match.Pattern) string {
	if all := p.Alternatives(); len(all) > 1 { // as the one that lacks most
		states := map[string]bool{}
		for _, a := range all {
			states[n.of(a)] = true
		}
		for _, s := range []string{NeedLeftOut, NeedLines} {
			if states[s] {
				return s
			}
		}
		return NeedListed
	}
	var names []string
	switch p.Kind {
	case match.Exact:
		names = []string{p.Value}
	case match.Suffix:
		names = []string{p.Value, "www." + p.Value}
	case match.Subdomains:
		names = []string{"www." + p.Value}
	default:
		// Whether one pattern has all of another's names is not told: only the
		// same one, and every site.
		switch k := (needKey{p.Kind, p.Value}); {
		case n.out[k]:
			return NeedLeftOut
		case n.all || n.named || n.in[k]:
			return NeedListed
		}
		return NeedLines
	}
	if slices.ContainsFunc(names, n.list.Excludes) {
		return NeedLeftOut
	}
	if slices.ContainsFunc(names, func(name string) bool { return !n.list.Covers(name) }) {
		return NeedLines
	}
	return NeedListed
}
