package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
)

// ToUpgrade is a policy as its page has it, in any version before 2.2.
type ToUpgrade struct {
	Text        string   `json:"text"` // its rules, with its ASNs and networks
	Tab         string   `json:"tab"`  // its MITM tab
	Apps        []string `json:"apps"`
	ExcludeApps []string `json:"exclude_apps"`
	Lists       []string `json:"lists"` // names
	AllTraffic  bool     `json:"all_traffic"`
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
	if old(text) {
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
	box := convert.Box{Apps: apps, ExcludeApps: q.ExcludeApps, Lists: q.Lists, All: q.AllTraffic}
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
			box.ListsRoute = box.ListsRoute || slices.ContainsFunc(s.Set().Rules, func(r *hiss.Rule) bool { return r.Does("route") != nil || r.Does("redirect") != nil })
			box.ListsLookup = box.ListsLookup || slices.ContainsFunc(s.Set().Rules, func(r *hiss.Rule) bool { return r.Trigger == "lookup" })
		}
	}
	up := convert.Apps(text, box)
	for _, n := range up.Notes {
		note("", n.Text, n.Lost)
	}
	out.Text = up.Text
	return out, nil
}
