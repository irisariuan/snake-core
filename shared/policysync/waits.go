package policysync

import (
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
)

// MITM rules that come from another device wait for the person's yes on each
// device (config.Policy.MITMHeld), and what they agreed to before goes on
// meanwhile (MITMAgreed).

func useMITM(p *config.Policy) { p.MITMHeld, p.MITMAgreed = false, nil }

// withListLines is the policy with the lines of its MITM lists behind its own.
func withListLines(c *config.Config, p config.Policy) config.Policy {
	if len(p.MITMLists) > 0 {
		p.MITM = slices.Clone(p.MITM)
		for _, n := range p.MITMLists {
			if i := mitmList(c.MITMLists, n); i >= 0 {
				p.MITM = append(p.MITM, c.MITMLists[i].Lines...)
			}
		}
	}
	return p
}

func mitmList(all []config.MITMList, name string) int {
	return slices.IndexFunc(all, func(l config.MITMList) bool { return l.Name == name })
}

func ruleList(all []config.RuleList, name string) int {
	return slices.IndexFunc(all, func(l config.RuleList) bool { return l.Name == name })
}

func sameContent(a, b []config.ContentRule) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}

// opensMore: p of the settings c may open or change something that old, the
// same policy in the settings was, did not: it has other rules, or it is for
// other traffic and they are not only names (content rules would change that
// traffic too).
func opensMore(c *config.Config, p config.Policy, was *config.Config, old config.Policy) bool {
	if c.TabMark(p) != "" {
		return !c.SameTab(p, was, old) || !sameContent(p.Content, old.Content)
	}
	all := withListLines(c, p)
	if !slices.Equal(all.MITM, withListLines(was, old).MITM) || !sameContent(p.Content, old.Content) {
		return true
	}
	return !sameTraffic(c, p, was, old) && (c.TakesNothing(p) || len(p.Content) > 0 || !allPlain(all.MITM))
}

// sameTraffic: they are for the same traffic, also by what is in their rule
// lists, whatever those are called.
func sameTraffic(c *config.Config, p config.Policy, was *config.Config, old config.Policy) bool {
	if c.TabMark(p)+was.TabMark(old) != "" && config.IsHiss(p.Domains) && config.IsHiss(old.Domains) {
		return c.Traffic(p) == was.Traffic(old)
	}
	return takesSame(p, old) && slices.EqualFunc(p.Lists, old.Lists, func(n, before string) bool {
		now, ok := listRules(c, n)
		then, had := listRules(was, before)
		return ok == had && slices.Equal(now, then) && (ok || n == before)
	})
}

// listRules are the rules in a rule list.
func listRules(c *config.Config, name string) (all []string, ok bool) {
	i := ruleList(c.RuleLists, name)
	if i < 0 {
		return nil, false
	}
	l := c.RuleLists[i]
	all = slices.Concat(l.Domains, l.CIDRs)
	for _, n := range l.ASNs {
		all = append(all, strconv.Itoa(n))
	}
	return all, true
}

// takesSame: they name the same traffic, but for their rule lists.
func takesSame(p, old config.Policy) bool {
	return p.AllTraffic == old.AllTraffic && p.AllTrafficRules == old.AllTrafficRules && slices.Equal(p.Apps, old.Apps) && slices.Equal(p.ExcludeApps, old.ExcludeApps) &&
		slices.Equal(p.Domains, old.Domains) && slices.Equal(p.ASNs, old.ASNs) && slices.Equal(p.CIDRs, old.CIDRs)
}

func allPlain(lines []string) bool {
	return !slices.ContainsFunc(lines, func(l string) bool { return !isPlainName(l) })
}

// isPlainName: the line is a name, or opens nothing: it says the same for any
// traffic.
func isPlainName(line string) bool {
	return strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") || strings.IndexFunc(line, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.')
	}) < 0
}

// opensMoreHere: the MITM lines of p that only this device has now open or
// change something else because of what came from the other devices: the round
// did not see these lines. p is of the settings c, and was old in was.
func opensMoreHere(c *config.Config, p config.Policy, was *config.Config, old config.Policy) bool {
	mine := rulesHere(p).MITM
	if len(mine) == 0 {
		return false
	}
	// What waited is asked about again: the round decided without them.
	if old.MITMHeld {
		return true
	}
	led := setOf(was.Redirects(old))
	return slices.ContainsFunc(c.Redirects(p), func(l string) bool { return !led[l] }) || !sameTraffic(c, p, was, old) && (c.TakesNothing(p) || !allPlain(mine))
}

// needsYes says whether the person has to agree to the MITM rules of p, which
// is of the settings c, when it was old in the settings was (nil: it is new).
func needsYes(c *config.Config, p config.Policy, was *config.Config, old *config.Policy) bool {
	all, one := withListLines(c, p), c.TabMark(p) != ""
	if (one || len(p.MITM)+len(p.Content)+len(p.MITMLists) > 0) && (old == nil || old.MITMHeld || opensMore(c, p, was, *old)) {
		return true
	}
	if len(all.MITM) == 0 && !one && !p.MITMAuto {
		return false
	}
	// Nor where a redirect: rule leads a site that it opens, or what it opens by
	// itself because of such a rule.
	leads, led := c.Redirects(p), set{}
	if old != nil {
		led = setOf(was.Redirects(*old))
	}
	if slices.ContainsFunc(leads, func(l string) bool { return !led[l] }) {
		return true
	}
	return p.MITMAuto && len(leads) > 0 && (old == nil || !old.MITMAuto || old.MITMHeld)
}

// agreedTo is what the MITM tab of a policy whose rules are used says.
func agreedTo(c *config.Config, p config.Policy) config.MITMAgreed {
	if a, ok := c.Agree(p); ok {
		return a
	}
	return config.MITMAgreed{Lines: withListLines(c, p).MITM, Content: p.Content, Auto: p.MITMAuto, Redirects: c.Redirects(p)}
}

func isEmpty(a config.MITMAgreed) bool {
	return len(a.Lines)+len(a.Content)+len(a.Texts) == 0 && !a.Auto
}

// goingOn is the policy p of the settings c, whose rules wait, with what it
// goes on with: what it used as old in the settings was. Where that is all it
// says now, nothing has to wait any more.
func goingOn(c *config.Config, p config.Policy, was *config.Config, old *config.Policy) config.Policy {
	if old == nil {
		return p
	}
	var a config.MITMAgreed
	if !old.MITMHeld {
		a = agreedTo(was, *old)
	} else if old.MITMAgreed != nil {
		a = *old.MITMAgreed
	}
	if !sameTraffic(c, p, was, *old) {
		// Only rules that are names of sites say the same for other traffic.
		a.Content = nil
		if len(a.Texts) > 0 { // these have the sites that "*" stood for
			if a.AnySite() {
				a = config.MITMAgreed{}
			}
		} else if config.IsHiss(a.Lines) { // which say nothing by themselves
			a.Lines, a.Auto = nil, false // the lines with ! hold for Auto too
		}
		if len(a.Texts) == 0 {
			a.Lines = filter(a.Lines, isPlainName)
		}
		if c.TakesNothing(p) {
			a = config.MITMAgreed{}
		}
	}
	now, known := agreedTo(c, p), setOf(a.Redirects)
	if !isEmpty(a) && now.Mark == a.Mark && (a.Mark != "" || slices.Equal(now.Lines, a.Lines)) && sameContent(now.Content, a.Content) && (a.Auto || !now.Auto) &&
		!slices.ContainsFunc(now.Redirects, func(r string) bool { return !known[r] }) {
		useMITM(&p)
	} else if isEmpty(a) && old.MITMAgreed == nil {
		p.MITMAgreed = nil
	} else {
		p.MITMAgreed = &a
	}
	return p
}

// Settle is a policy whose MITM rules an app keeps waiting, as far as the app cannot know
// better: it does not read the rules. p is of the settings c, and was old in the settings
// was. Where they are what the person agreed to already, they wait no more; else the
// policy goes on with what it used. Only for one with rules in version 2.1.
func Settle(c *config.Config, p config.Policy, was *config.Config, old config.Policy) config.Policy {
	if !p.MITMHeld || p.From != nil || c.TabMark(p) == "" {
		return p
	}
	if !needsYes(c, p, was, &old) {
		useMITM(&p)
		return p
	}
	return goingOn(c, p, was, &old)
}

// undecided: the list l came with other lines while a version waited in was, or
// with the version that was turned down there. Accepting all that comes in is
// no yes to these.
func undecided(l, was config.MITMList) bool {
	return was.Waiting != nil && !slices.Equal(was.Lines, l.Lines) || was.Skipped != "" && was.Skipped == config.LinesMark(l.Lines)
}

func intersects(names []string, s set) bool {
	return slices.ContainsFunc(names, func(n string) bool { return s[n] })
}
