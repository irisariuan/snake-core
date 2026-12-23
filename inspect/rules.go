// Package inspect applies the content rules (config.MITM.Rules) to the HTTP
// messages of intercepted connections (package mitm) and keeps the traffic
// for the live viewer. The matching is that of package shared/content, which
// the router uses too.
package inspect

import (
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/content"
)

// Set is the content rules that are on.
type Set struct {
	Rules []*content.Rule
	apps  [][]config.AppRule // of each rule
}

// Compile compiles the rules that are on. Those that do not compile are
// left out (validation refuses them at save). nil: there are none.
func Compile(rules []config.ContentRule) *Set {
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
	if len(s.Rules) == 0 {
		return nil
	}
	return s
}

// For is the rules for an app's connections to a site; nil: there are none.
func (s *Set) For(app config.App, site string) *Set {
	if s == nil {
		return nil
	}
	out := &Set{}
	for i, r := range s.Rules {
		if content.Covers(r.Sites, site) && coversApp(s.apps[i], app) {
			out.Rules, out.apps = append(out.Rules, r), append(out.apps, s.apps[i])
		}
	}
	if len(out.Rules) == 0 {
		return nil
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

func (s *Set) pick(site, path, direction, where string) []*content.Rule {
	if s == nil {
		return nil
	}
	return content.Pick(s.Rules, site, path, direction, where)
}
