package intercept

import (
	"github.com/irisariuan/snake-core/shared/config"
	extensions "github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// hissList is what the MITM tab of a policy in version 2 says (package
// interception of snake-hiss).
type hissList struct {
	m     *Proxy
	rules *interception.Rules
	apps  map[string][]config.AppRule
	auto  bool // config.Intercept.Auto
	after int  // the Index of its rules is after those of the content rules
}

func (m *Proxy) compileHiss(p config.Intercept) *hissList {
	d, errs := interception.CompileWith([]string{p.Hiss}, p.Rules, extensions.Names(p.Extensions))
	if len(errs) > 0 { // an older Snake saved it (config.Load): it counts as a whole, so nothing is opened
		d, _ = interception.Compile("", nil)
		p.Auto = false
	}
	return &hissList{m: m, rules: d, apps: config.HissApps(d.Set()), auto: p.Auto, after: len(p.Content)}
}

// any reports whether some site can be opened for a policy's connections, or for
// those that its rules lead elsewhere (config.Led).
func (l *hissList) any(policy int) bool {
	return l != nil && (l.rules.Any() || l.auto && policy < 0)
}

func (l *hissList) covers(policy int, app config.App, name string) bool {
	at := l.conn(policy, app, name)
	return l.rules.Opens(at) || l.auto && policy < 0 && name != "" && !l.rules.Excludes(at)
}

// conn is what is known of an app's connection to a site.
func (l *hissList) conn(policy int, app config.App, name string) interception.Conn {
	var call func(q *hiss.Call) ruleset.Told
	if l.m.Call != nil && name != "" {
		call = func(q *hiss.Call) ruleset.Told { return l.m.Call(app, name, q) }
	}
	return interception.Conn{Call: call, Site: name, Device: app.Device, Policy: max(policy, -policy), Sessions: l.m.Sessions,
		Facts: func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
			switch fact {
			case "app", "device", "group":
				return config.WhoFact(fact, in, app, l.apps)
			case "network":
				if l.m.Network != nil {
					return l.m.Network(in["name"].Value().Text)
				}
			case "protocol": // QUIC is not opened
				return hiss.Value{Kind: hiss.Word, Text: "tcp"}, true
			}
			return v, false
		}}
}

// rulesFor is what is done with such a connection, if it is opened.
func (l *hissList) rulesFor(policy int, app config.App, name string) []*content.Rule {
	rules := l.rules.For(l.conn(policy, app, name))
	for _, r := range rules { // they are made for this call
		r.Index += l.after
	}
	return rules
}
