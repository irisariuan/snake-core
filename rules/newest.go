package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// ToUpgrade is a policy as its page has it, in any version before 2.2.
type ToUpgrade struct {
	Text        string   `json:"text"` // its rules, with its ASNs and networks
	Tab         string   `json:"tab"`  // its MITM tab
	Apps        []string `json:"apps"`
	ExcludeApps []string `json:"exclude_apps"`
	Lists       []string `json:"lists"` // names
	AllTraffic  bool     `json:"all_traffic"`
	// AllTrafficRules: its rules are used too then.
	AllTrafficRules bool `json:"all_traffic_rules"`
	// RulesHere: some of it is kept on this device only (config.Policy.RulesHere).
	RulesHere bool `json:"rules_here"`
}

// ToNewest writes all that a policy is for as one text in version 2.2 with the same meaning:
// its rules, its MITM tab, its apps and its rule lists. The policy then has nothing of that
// beside its text. With something lost it is to stay as it is.
func ToNewest(c *config.Config, q ToUpgrade) (Upgraded, error) {
	out := Upgraded{Notes: []ConvertedNote{}}
	note := func(rule, text string, lost bool) {
		if lost {
			out.Lost++
		}
		out.Notes = append(out.Notes, ConvertedNote{Rule: rule, Text: text, Lost: lost})
	}
	text, tab, apps := q.Text, q.Tab, q.Apps
	blank := func(s string) bool { return strings.TrimSpace(s) == "" }
	old := func(s string) bool { return !blank(s) && !config.IsHiss(strings.Split(s, "\n")) }
	if config.IsNewer22(text) {
		return out, errors.New("these rules are in the newest version already")
	}
	if q.RulesHere {
		return out, errors.New("some apps or rules of this policy are kept on this device only, and one text cannot say that yet: it stays in its version until they are not")
	}
	routed := false // it had a rule that takes something
	if old(text) {
		routed = routes(strings.Split(text, "\n"))
		got, err := toHiss(ToConvert{Apps: apps, Text: text, AllTraffic: q.AllTraffic, Lists: len(q.Lists) > 0}, true)
		if err != nil {
			return out, err
		}
		for _, n := range got.Notes {
			note(n.Rule, n.Text, n.Lost)
		}
		text, apps = got.Text, got.Apps
	}
	if old(tab) {
		got, err := Convert(ToConvert{Text: tab, Mode: ModeIntercept})
		if err != nil {
			return out, err
		}
		for _, n := range got.Notes {
			note(n.Rule, n.Text, n.Lost)
		}
		tab = got.Text
	}
	switch {
	case !config.IsNewer(text) && !config.IsNewer(tab):
		up := hiss.Upgrade(text, tab)
		for _, n := range up.Notes {
			note(n.Rule, n.Text, n.Lost)
		}
		text = up.Text
	case !blank(tab):
		return out, errors.New("its rules and its MITM tab are in different versions: make one text of them first")
	}
	if q.AllTraffic && !q.AllTrafficRules {
		s, errs := config.CompileText(text, ask.Names(c.Extensions))
		if len(errs) > 0 {
			return out, errs[0]
		}
		if _, all := s.Set().AllTraffic(false, "app", "device", "group"); all.Key() != "" {
			note("", "its rules are not used now, but from version 2.2 on a line that names an app or a device also says for whom All Traffic is: take these lines out first", true)
		}
	}
	box := convert.Box{Apps: apps, ExcludeApps: q.ExcludeApps, Lists: q.Lists, ListsRoute: routed, All: q.AllTraffic}
	named := false // rules name apps themselves
	if len(q.Lists) > 0 {
		for _, n := range q.Lists {
			if _, ok := c.List(n); !ok {
				return out, fmt.Errorf("there is no rule list %q", n)
			}
		}
		texts, err := c.HissTexts(config.Policy{Domains: []string{"@rules 2.2"}, Lists: q.Lists})
		if err != nil {
			return out, err
		}
		for i, t := range texts.All[1:] {
			s, errs := config.CompileText(t, ask.Names(c.Extensions))
			if len(errs) > 0 {
				return out, fmt.Errorf("the rule list %q has a mistake: %w", strings.Join(texts.Lists[i+1], ", "), errs[0])
			}
			named = named || len(config.HissApps(s.Set())) > 0
			box.ListsRoute = box.ListsRoute || slices.ContainsFunc(s.Set().Rules, func(r *hiss.Rule) bool { return r.Does("route") != nil || r.Does("redirect") != nil })
			box.ListsLookup = box.ListsLookup || slices.ContainsFunc(s.Set().Rules, func(r *hiss.Rule) bool { return r.Trigger == "lookup" })
		}
	}
	if s, errs := config.CompileText(text, ask.Names(c.Extensions)); len(errs) == 0 {
		named = named || len(config.HissApps(s.Set())) > 0
	}
	if named && (q.AllTraffic || len(apps)+len(q.ExcludeApps) > 0) {
		note("", "leak protection is for the apps and devices that the rules take then, no longer for all that the policy was for", false)
	}
	up := convert.Apps(text, box)
	for _, n := range up.Notes {
		note("", n.Text, n.Lost)
	}
	out.Text = up.Text
	return out, nil
}

// routes: one of these lines in version 1 takes sites or addresses, also if another one
// always comes before it. Without one a policy takes all that its apps do.
func routes(lines []string) bool {
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
		_, notIP := netip.ParseAddr(lines[i])
		_, notNet := netip.ParsePrefix(lines[i])
		if notIP == nil || notNet == nil || strings.HasPrefix(strings.ToLower(lines[i]), "asn:") {
			return true
		}
	}
	return ruleset.Compile("", lines, nil, nil, nil).Routes()
}
