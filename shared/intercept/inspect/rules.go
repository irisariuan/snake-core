// Package inspect applies the content rules (config.Policy.Content) to the HTTP
// messages of intercepted connections (package intercept) and keeps the traffic
// for the live viewer. The matching, the editing and the viewer are those of
// packages snake-hiss/content and shared/inspect, which the router uses too.
package inspect

import (
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// Set is the content rules that are on.
type Set struct {
	Rules []*content.Rule
	apps  [][]config.AppRule // of each rule
}

// Compile compiles the rules that are on, and behind them the actions of the
// list of sites. Those that do not compile are left out (validation refuses
// them at save). nil: there are none.
func Compile(rules []config.ContentRule, actions []sitelist.Action) *Set {
	s := &Set{}
	for i, r := range rules {
		if r.Disabled {
			continue
		}
		apps, err := r.AppRules()
		if err != nil {
			continue
		}
		c, err := content.Rule{Name: r.Name, Index: i + 1, Sites: r.Sites, Direction: r.Direction, Where: r.Where,
			Pattern: r.Pattern, Regex: r.Regex, Action: r.Action, Replace: r.Replace}.Compile()
		if err != nil {
			continue
		}
		s.Rules, s.apps = append(s.Rules, c), append(s.apps, apps)
	}
	for _, a := range actions {
		apps, err := config.ContentRule{Apps: a.Apps}.AppRules()
		if err != nil {
			continue
		}
		for _, r := range a.Rules {
			r := *r
			r.Index += len(rules)
			s.Rules, s.apps = append(s.Rules, &r), append(s.apps, apps)
		}
	}
	if len(s.Rules) == 0 {
		return nil
	}
	return s
}

// And is s with rules behind it that are chosen for a connection already; nil:
// there are none.
func (s *Set) And(rules []*content.Rule) *Set {
	if len(rules) == 0 {
		return s
	}
	out := &Set{Rules: rules, apps: make([][]config.AppRule, len(rules))}
	if s != nil {
		out.Rules, out.apps = slices.Concat(s.Rules, rules), slices.Concat(s.apps, out.apps)
	}
	return out
}

// For is the rules for an app's connections to a site; nil: there are none.
func (s *Set) For(app config.App, site string) *Set {
	if s == nil {
		return nil
	}
	out := &Set{}
	for i, r := range s.Rules {
		if r.Covers(site) && coversApp(s.apps[i], app) {
			out.Rules, out.apps = append(out.Rules, r), append(out.apps, s.apps[i])
		}
	}
	if len(out.Rules) == 0 {
		return nil
	}
	return out
}

// Fakes reports whether some requests to a site, of those the set is For, and
// whether all are answered without it.
func (s *Set) Fakes(site string) (some, all bool) {
	if s == nil {
		return false, false
	}
	return content.Fakes(s.Rules, site)
}

// LeadsTo reports whether some requests to a site, of those the set is For, are
// led to the other site to.
func (s *Set) LeadsTo(site, to string) bool {
	return s != nil && content.LeadsTo(s.Rules, site, to)
}

// otherSet keeps the rules of two sets apart by their Index.
const otherSet = 1 << 20

// With is s with the rules of o behind them; nil: there are none.
func (s *Set) With(o *Set) *Set {
	switch {
	case o == nil:
		return s
	case s == nil:
		return o
	}
	out := &Set{Rules: slices.Clone(s.Rules), apps: slices.Concat(s.apps, o.apps)}
	for _, r := range o.Rules {
		r := *r
		r.Index += otherSet // the viewer counts by it
		out.Rules = append(out.Rules, &r)
	}
	return out
}

func coversApp(apps []config.AppRule, app config.App) bool {
	for _, a := range apps {
		if a.Match(app) {
			return true
		}
	}
	return len(apps) == 0
}
