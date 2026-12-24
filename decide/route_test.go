package decide

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Where if:, route: and drop[...]: rules stand among a policy's others.
// Nothing is open: conditions do not hold.
func TestRouteRulesOrder(t *testing.T) {
	const cond = "if:c.example;then:route:t.example;else:drop:e.example;finally:route:f.example"
	for _, tc := range []struct {
		domains []string
		name    string
		rule    string // "": no rule, the flow goes out directly
		action  string
	}{
		// Before plain rules, after drop: and session: rules.
		{[]string{"x.example", "route:x.example"}, "x.example", "route:x.example", config.ActionTunnel},
		{[]string{"route:x.example", "session:x.example"}, "x.example", "session:x.example", config.ActionTunnel},
		{[]string{"route:x.example", "drop:x.example"}, "x.example", "drop:x.example", config.ActionBlock},
		{[]string{"route:x.example", "!x.example"}, "x.example", "", config.ActionDirect},
		// Top to bottom: the last one counts.
		{[]string{"route:x.example", "drop[ttl=5m]:x.example"}, "x.example", "drop[ttl=5m]:x.example", config.ActionBlock},
		{[]string{"drop[ttl=5m]:x.example", "route:x.example"}, "x.example", "route:x.example", config.ActionTunnel},
		// drop[...]: comes before session:, and has the others apply too.
		{[]string{"drop[ttl=5m]:x.example", "session:x.example"}, "x.example", "drop[ttl=5m]:x.example", config.ActionBlock},
		// The parts.
		{[]string{cond}, "e.example", cond, config.ActionBlock},
		{[]string{cond}, "f.example", cond, config.ActionTunnel},
		{[]string{cond}, "t.example", "", config.ActionDirect},
		{[]string{cond, "t.example"}, "t.example", "t.example", config.ActionTunnel},
		// Names after if: are routed like plain rules, unless negated.
		{[]string{cond}, "c.example", cond, config.ActionTunnel},
		{[]string{"if:c.example;then:route:t.example;else:drop:c.example"}, "c.example", "if:c.example;then:route:t.example;else:drop:c.example", config.ActionTunnel},
		{[]string{"if:and:(a.example, not:c.example);then:route:t.example"}, "c.example", "", config.ActionDirect},
		{[]string{cond, "drop:c.example"}, "c.example", "drop:c.example", config.ActionBlock},
		{[]string{cond, "!c.example"}, "c.example", "", config.ActionDirect},
	} {
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}},
			Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: tc.domains}}}
		e := New(c, nil)
		if v := e.Decide(Flow{Names: []string{tc.name}, Network: "tcp", Port: 443}); v.Action != tc.action || v.Rule != tc.rule || v.Matched != (tc.rule != "") {
			t.Errorf("%q, %s: %+v", tc.domains, tc.name, v)
		}
		if len(e.Unsupported) != 0 {
			t.Errorf("%q: %q", tc.domains, e.Unsupported)
		}
	}
}

// The same with a CNAME chain, for a policy's apps, and for a lookup (no
// network yet). Rules of one app and of a later policy count when an if:
// rule says nothing.
func TestRouteRulesInContext(t *testing.T) {
	const idle = "if:c.example;then:route:x.example"
	curl := config.App{Path: "/usr/bin/curl"}
	for _, tc := range []struct {
		what     string
		policies []config.Policy
		flow     Flow
		policy   int // 0: none
		rule     string
	}{
		{"alias has the route: rule", []config.Policy{{Domains: []string{"route:cdn.example"}}},
			Flow{Names: []string{"x.example", "cdn.example"}, Network: "tcp", Port: 443}, 1, "route:cdn.example"},
		{"lookup", []config.Policy{{Domains: []string{"route:x.example"}}},
			Flow{Names: []string{"x.example"}}, 1, "route:x.example"},
		{"app", []config.Policy{{Apps: []string{"name:curl"}, Domains: []string{"route:x.example"}}},
			Flow{App: curl, Names: []string{"x.example"}, Network: "tcp", Port: 443}, 1, "route:x.example"},
		// Such rules are the policy's sites: it does not take the whole app.
		{"app, another site", []config.Policy{{Apps: []string{"name:curl"}, Domains: []string{idle}}},
			Flow{App: curl, Names: []string{"y.example"}, Network: "tcp", Port: 443}, 0, ""},
		// One that only blocks leaves it a policy for the whole app.
		{"app, only a block", []config.Policy{{Apps: []string{"name:curl"}, Domains: []string{"if:c.example;then:drop:x.example"}}},
			Flow{App: curl, Names: []string{"y.example"}, Network: "tcp", Port: 443}, 1, "app"},
		// Asked for where its connections may go, whatever holds now.
		{"lookup of a branch", []config.Policy{{Domains: []string{"if:c.example;then:route:x.example;else:drop:x.example"}}},
			Flow{Names: []string{"x.example"}, Lookup: true}, 1, "if:c.example;then:route:x.example;else:drop:x.example"},
		// An app with sites of its own does not switch the rule off for others.
		{"beside a site of one app", []config.Policy{{Domains: []string{"if:c.example;then:drop:x.example;else:drop:x.example", "app:(name:wget):y.example"}}},
			Flow{App: curl, Names: []string{"x.example"}, Network: "tcp", Port: 443}, 1, "if:c.example;then:drop:x.example;else:drop:x.example"},
		{"lookup of a blocked branch", []config.Policy{{Domains: []string{"if:c.example;then:drop:x.example;else:drop:x.example", "x.example"}}},
			Flow{Names: []string{"x.example"}, Lookup: true}, 1, "x.example"},
		{"site of one app", []config.Policy{{Domains: []string{idle, "app:(name:curl):x.example"}}},
			Flow{App: curl, Names: []string{"x.example"}, Network: "tcp", Port: 443}, 1, "app:(name:curl):x.example"},
		{"later policy", []config.Policy{{Domains: []string{idle}}, {Domains: []string{"x.example"}}},
			Flow{Names: []string{"x.example"}, Network: "tcp", Port: 443}, 2, "x.example"},
	} {
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}}
		for i, p := range tc.policies {
			p.ID, p.Name, p.Enabled, p.Tunnels = i+1, "p", true, []string{"t"}
			c.Policies = append(c.Policies, p)
		}
		if v := New(c, nil).Decide(tc.flow); v.Policy != tc.policy || v.Rule != tc.rule {
			t.Errorf("%s: %+v", tc.what, v)
		}
	}
}
