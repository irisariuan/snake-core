package policysync

import (
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Rules of a policy that are only this device's (config.RulesHere).

// rulesOf joins the lines of a rule for sites that has several.
func rulesOf(lines []string) []string {
	var out []string
	for _, l := range match.Group(lines) {
		out = append(out, l.Text)
	}
	return out
}

func linesOf(rules []string) []string {
	var out []string
	for _, r := range rules {
		out = append(out, strings.Split(r, "\n")...)
	}
	return out
}

// parted is all in what is marked and the rest.
func parted[T comparable](marks, all []T) (here, rest []T) {
	if len(marks) == 0 {
		return nil, all
	}
	on := map[T]bool{}
	for _, m := range marks {
		on[m] = true
	}
	for _, x := range all {
		if on[x] {
			here = append(here, x)
		} else {
			rest = append(rest, x)
		}
	}
	return here, rest
}

func partedRules(marks, lines []string) (here, rest []string) {
	if len(marks) == 0 {
		return nil, lines
	}
	here, rest = parted(marks, rulesOf(lines))
	return here, linesOf(rest)
}

func isNoRule(h config.RulesHere) bool { return countHere(h) == 0 }

func countHere(h config.RulesHere) int {
	return len(h.Domains) + len(h.ASNs) + len(h.CIDRs) + len(h.Apps) + len(h.ExcludeApps) + len(h.MITM)
}

// inHiss: the policy's rules are in version 2, or its MITM tab, where it has no
// other rules.
func inHiss(p config.Policy) bool { return config.IsHiss(p.Domains) || config.IsHiss(p.MITM) }

// fitting are those that a policy in version 2 can have.
func fitting(h config.RulesHere) config.RulesHere {
	return config.RulesHere{Apps: filter(h.Apps, covers), ExcludeApps: h.ExcludeApps}
}

// fittingNew are those of was that p can have, which came in version 2. A change
// of the version can move the apps into the rules. Then an app of this device
// alone would limit all of them to itself.
func fittingNew(p, was config.Policy) config.RulesHere {
	h := fitting(rulesHere(was))
	if !inHiss(was) && !coversApps(p) {
		h.Apps = nil
	}
	return h
}

// partedPolicy is what the policy has here, and the policy as the other devices
// have it.
func partedPolicy(p config.Policy) (h config.RulesHere, rest config.Policy) {
	rest = p
	m := p.RulesHere
	if m == nil {
		return h, rest
	}
	rest.RulesHere = nil
	h.Domains, rest.Domains = partedRules(m.Domains, p.Domains)
	h.ASNs, rest.ASNs = parted(m.ASNs, p.ASNs)
	h.CIDRs, rest.CIDRs = parted(m.CIDRs, p.CIDRs)
	h.Apps, rest.Apps = parted(m.Apps, p.Apps)
	h.ExcludeApps, rest.ExcludeApps = parted(m.ExcludeApps, p.ExcludeApps)
	h.MITM, rest.MITM = parted(m.MITM, p.MITM)
	if p.MITMAgreed != nil {
		a := *p.MITMAgreed
		_, a.Lines = parted(m.MITM, a.Lines)
		_, a.Redirects = parted(linesOf(m.Domains), a.Redirects)
		rest.MITMAgreed = &a
	}
	return h, rest
}

func rulesHere(p config.Policy) config.RulesHere { h, _ := partedPolicy(p); return h }

func withoutHere(p config.Policy) config.Policy { _, rest := partedPolicy(p); return rest }

// addingHere is p, as it came from the other devices, with the lines that was
// has here. In a MITM tab the first line that fits counts, and of the rules for
// sites the last one that does, so this device's win. A line that they have by
// now is everyone's. In version 2 the rules count together, so of this device's
// lines only the apps that it covers are added there (fittingNew).
func addingHere(p, was config.Policy) config.Policy {
	if was.RulesHere == nil {
		return p
	}
	h, old := partedPolicy(was)
	if inHiss(p) {
		on := setOf(h.Apps)
		h = fittingNew(p, was)
		fits := setOf(h.Apps)
		// Without their mark they would go to all devices.
		was.Apps = filter(was.Apps, func(a string) bool { return !on[a] || fits[a] })
	}
	var n config.RulesHere
	n.Domains, p.Domains = added(h.Domains, p.Domains, old.Domains, was.Domains, false, rulesOf, linesOf)
	n.ASNs, p.ASNs = added(h.ASNs, p.ASNs, old.ASNs, was.ASNs, false, nil, nil)
	n.CIDRs, p.CIDRs = added(h.CIDRs, p.CIDRs, old.CIDRs, was.CIDRs, false, nil, nil)
	n.Apps, p.Apps = added(h.Apps, p.Apps, old.Apps, was.Apps, false, nil, nil)
	n.ExcludeApps, p.ExcludeApps = added(h.ExcludeApps, p.ExcludeApps, old.ExcludeApps, was.ExcludeApps, false, nil, nil)
	n.MITM, p.MITM = added(h.MITM, p.MITM, old.MITM, was.MITM, !config.IsHiss(p.MITM), nil, nil) // in Hiss the first line says that it is
	p.RulesHere = nil
	if !isNoRule(n) {
		p.RulesHere = &n
	}
	agreeHere(&p)
	return p
}

func added[T comparable](mine, theirs, old, was []T, first bool, rules, lines func([]T) []T) (marks, all []T) {
	if len(mine) == 0 {
		return nil, theirs
	}
	// Nothing came: they stay where they are.
	if slices.Equal(theirs, old) {
		return mine, was
	}
	has := theirs
	if rules != nil {
		has = rules(theirs)
	}
	known := map[T]bool{}
	for _, x := range has {
		known[x] = true
	}
	for _, x := range mine {
		if !known[x] {
			marks = append(marks, x)
		}
	}
	fresh := marks
	if lines != nil {
		fresh = lines(marks)
	}
	if first {
		return marks, slices.Concat(fresh, theirs)
	}
	return marks, slices.Concat(theirs, fresh)
}

// agreeHere: while rules from elsewhere wait, the lines written here do not.
func agreeHere(p *config.Policy) {
	h := rulesHere(*p)
	if !p.MITMHeld || len(h.MITM) == 0 && (len(h.Domains) == 0 || p.MITMAgreed == nil) {
		return
	}
	var a config.MITMAgreed
	if p.MITMAgreed != nil {
		a = *p.MITMAgreed
	}
	has, leads := setOf(a.Lines), setOf(a.Redirects)
	a.Lines = append(filter(h.MITM, func(l string) bool { return !has[l] }), a.Lines...)
	a.Redirects = append(slices.Clone(a.Redirects), filter(linesOf(h.Domains), func(l string) bool { return config.IsRedirect(l) && !leads[l] })...)
	p.MITMAgreed = &a
}

// broaderElsewhere: without its lines of this device the policy would take
// more (every site of its apps, these sites of every app, MITM rules for what
// no policy takes), or not work: a rule names an app by a tag that it does not
// have there. nil: neither. c has the rule lists.
func broaderElsewhere(c *config.Config, p config.Policy) *Why {
	if p.RulesHere == nil {
		return nil
	}
	q := withoutHere(p)
	tags, there := appTags(p), appTags(q)
	for _, l := range q.Domains {
		if t := siteTag(l); t != "" && !there[t] {
			if tags[t] {
				return &Why{Kind: WhyTag, Name: t}
			}
			break
		}
	}
	covers := coversApps(q)
	switch {
	case coversApps(p) && !covers && (p.AllTraffic || hasPlainSites(q)):
		return &Why{Kind: WhyAllApps}
	case !p.AllTraffic && covers && takesWholeApps(c, q) && !takesWholeApps(c, p):
		return &Why{Kind: WhyAllSites}
	case q.TakesNothing() && !p.TakesNothing() && len(q.MITM)+len(q.Content)+len(q.MITMLists) > 0:
		return &Why{Kind: WhyMITM}
	}
	return nil
}

// ruleOptions are those in front of an app rule: [tag=safari;route=false]:
func ruleOptions(rule string) map[string]string {
	end := strings.Index(rule, "]:")
	if !strings.HasPrefix(rule, "[") || end < 0 {
		return nil
	}
	out := map[string]string{}
	for _, f := range strings.FieldsFunc(rule[1:end], func(r rune) bool { return r == ';' || r == ',' }) {
		if k, v, ok := strings.Cut(f, "="); ok && k != "" && v != "" {
			out[strings.ToLower(trim(k))] = strings.ToLower(trim(v))
		}
	}
	return out
}

func appTags(p config.Policy) set {
	out := set{}
	for _, a := range p.Apps {
		if t, ok := ruleOptions(trim(a))["tag"]; ok {
			out[t] = true
		}
	}
	return out
}

func siteTag(line string) string {
	l := trim(line)
	if len(l) < 4 || !strings.EqualFold(l[:4], "app[") {
		return ""
	}
	return ruleOptions(l[3:])["tag"]
}

// coversApps: it has apps that it covers, not only names for some.
func coversApps(p config.Policy) bool { return slices.ContainsFunc(p.Apps, covers) }

func covers(app string) bool {
	r := ruleOptions(trim(app))["route"]
	return r != "false" && r != "0"
}

func hasPlainSites(p config.Policy) bool {
	return len(p.ASNs)+len(p.CIDRs)+len(p.Lists) > 0 || slices.ContainsFunc(p.Domains, func(l string) bool {
		t := trim(l)
		return t != "" && t[0] != '#' && t[0] != '!' && !config.IsAppSite(l)
	})
}

// takesWholeApps: no line names sites to route (ruleset.Rules.Routes), so its
// apps are taken whole: exceptions, rules that only block and lines for one app
// do not change that.
func takesWholeApps(c *config.Config, p config.Policy) bool {
	return len(p.ASNs)+len(p.CIDRs) == 0 && !routesSites(p.Domains) && !slices.ContainsFunc(p.Lists, func(n string) bool {
		i := ruleList(c.RuleLists, n)
		// One that is gone: nothing is known of it.
		return i < 0 || len(c.RuleLists[i].ASNs)+len(c.RuleLists[i].CIDRs) > 0 || routesSites(c.RuleLists[i].Domains)
	})
}

// routing is what follows then:, else: or finally: and does not block.
var routing = regexp.MustCompile(`[;\n]\s*\w+:\s*route\s*[:\[]`)

func routesSites(lines []string) bool {
	if config.IsHiss(lines) {
		d, _ := ruleset.CompileHiss(strings.Join(lines, "\n"), nil)
		return d.Routes()
	}
	// Long lists mostly begin with a site.
	for _, l := range lines {
		if t := trim(l); t != "" && t[0] != '#' {
			if t[0] != '!' && isPlainName(t) {
				return true
			}
			break
		}
	}
	return slices.ContainsFunc(rulesOf(lines), func(rule string) bool {
		r := strings.ToLower(trim(rule))
		if r == "" || r[0] == '#' || r[0] == '!' || strings.HasPrefix(r, "drop:") || strings.HasPrefix(r, "drop[") || config.IsAppSite(rule) {
			return false
		}
		return !strings.HasPrefix(r, "if:") || routing.MatchString(r)
	})
}
