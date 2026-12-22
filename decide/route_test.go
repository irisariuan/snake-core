package decide

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

// The client keeps no sessions, so route: rules and the branches of if:
// rules do nothing. They must not hide the policy's other rules for the
// same names, which would then go out directly.
func TestRouteRulesDoNotHideOthers(t *testing.T) {
	const cond = "if:c.example;then:route:t.example;else:drop:e.example;finally:route:f.example"
	const plainNote = "p: if:/route: rules are not applied on this device yet"
	const condNote = plainNote + "; names after if: are still routed"
	for _, tc := range []struct {
		domains []string
		name    string
		rule    string // "": no rule, the flow goes out directly
		action  string
		note    string
	}{
		// The rule for the same name counts, whatever the order.
		{[]string{"route:x.example", "x.example"}, "x.example", "x.example", config.ActionTunnel, plainNote},
		{[]string{"x.example", "route:x.example"}, "x.example", "x.example", config.ActionTunnel, plainNote},
		{[]string{"route:www.x.example", "x.example"}, "www.x.example", "x.example", config.ActionTunnel, plainNote},
		{[]string{"route:x.example", "session:x.example"}, "x.example", "session:x.example", config.ActionTunnel, plainNote},
		{[]string{"route:x.example", "drop:x.example"}, "x.example", "drop:x.example", config.ActionBlock, plainNote},
		{[]string{cond, "t.example"}, "t.example", "t.example", config.ActionTunnel, condNote},
		{[]string{cond, "e.example"}, "e.example", "e.example", config.ActionTunnel, condNote},
		{[]string{cond, "f.example"}, "f.example", "f.example", config.ActionTunnel, condNote},
		// Names after if: are routed like plain rules, unless negated.
		{[]string{cond}, "c.example", cond, config.ActionTunnel, condNote},
		{[]string{"if:and:(a.example, not:c.example);then:route:t.example"}, "c.example", "", config.ActionDirect, condNote},
		{[]string{cond, "drop:c.example"}, "c.example", "drop:c.example", config.ActionBlock, condNote},
		{[]string{cond, "!c.example"}, "c.example", "", config.ActionDirect, condNote},
		// On their own the other names do nothing.
		{[]string{"route:x.example"}, "x.example", "", config.ActionDirect, plainNote},
		{[]string{cond}, "t.example", "", config.ActionDirect, condNote},
		{[]string{cond}, "e.example", "", config.ActionDirect, condNote},
	} {
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}},
			Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: tc.domains}}}
		e := New(c, nil)
		if v := e.Decide(Flow{Names: []string{tc.name}, Network: "tcp", Port: 443}); v.Action != tc.action || v.Rule != tc.rule || v.Matched != (tc.rule != "") {
			t.Errorf("%q, %s: %+v", tc.domains, tc.name, v)
		}
		if !slices.Equal(e.Unsupported, []string{tc.note}) {
			t.Errorf("%q: %q", tc.domains, e.Unsupported)
		}
	}
}

// The same with a CNAME chain, for a policy's apps, and for a lookup (no
// network yet). Rules of one app and of a later policy count too.
func TestRouteRulesDoNotHideOthersInContext(t *testing.T) {
	curl := config.App{Path: "/usr/bin/curl"}
	for _, tc := range []struct {
		what     string
		policies []config.Policy
		flow     Flow
		policy   int
		rule     string
	}{
		{"alias has the plain rule", []config.Policy{{Domains: []string{"route:x.example", "cdn.example"}}},
			Flow{Names: []string{"x.example", "cdn.example"}, Network: "tcp", Port: 443}, 1, "cdn.example"},
		{"alias has the route: rule", []config.Policy{{Domains: []string{"route:cdn.example", "x.example"}}},
			Flow{Names: []string{"x.example", "cdn.example"}, Network: "tcp", Port: 443}, 1, "x.example"},
		{"app", []config.Policy{{Apps: []string{"name:curl"}, Domains: []string{"route:x.example", "x.example"}}},
			Flow{App: curl, Names: []string{"x.example"}, Network: "tcp", Port: 443}, 1, "x.example"},
		{"site of one app", []config.Policy{{Domains: []string{"route:x.example", "app:(name:curl):x.example"}}},
			Flow{App: curl, Names: []string{"x.example"}, Network: "tcp", Port: 443}, 1, "app:(name:curl):x.example"},
		{"lookup", []config.Policy{{Domains: []string{"route:x.example", "x.example"}}},
			Flow{Names: []string{"x.example"}}, 1, "x.example"},
		{"later policy", []config.Policy{{Domains: []string{"route:x.example"}}, {Domains: []string{"x.example"}}},
			Flow{Names: []string{"x.example"}, Network: "tcp", Port: 443}, 2, "x.example"},
	} {
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}}
		for i, p := range tc.policies {
			p.ID, p.Name, p.Enabled, p.Tunnels = i+1, "p", true, []string{"t"}
			c.Policies = append(c.Policies, p)
		}
		if v := New(c, nil).Decide(tc.flow); v.Action != config.ActionTunnel || v.Policy != tc.policy || v.Rule != tc.rule {
			t.Errorf("%s: %+v", tc.what, v)
		}
	}
}
