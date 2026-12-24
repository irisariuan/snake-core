package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// An address after ! is left alone by the policy, as a name is.
func TestExcludedAddresses(t *testing.T) {
	curl := config.App{Path: "/usr/bin/curl"}
	flow := func(ip string, names ...string) Flow {
		return Flow{App: curl, Dst: netip.MustParseAddr(ip), Names: names, Network: "tcp", Port: 443}
	}
	type check struct {
		f    Flow
		rule string // "" for not matched
	}
	for _, tc := range []struct {
		name   string
		p      config.Policy
		checks []check
	}{
		{"out of a range", config.Policy{CIDRs: []string{"192.0.2.0/24", "2001:db8::/32"},
			Domains: []string{"!192.0.2.1", "!192.0.2.64/26 # a range", "!2001:db8::1"}}, []check{
			{flow("192.0.2.2"), "cidr:192.0.2.0/24"},
			{flow("192.0.2.1"), ""},
			{flow("::ffff:192.0.2.1"), ""},
			{flow("192.0.2.70"), ""},
			{flow("2001:db8::2"), "cidr:2001:db8::/32"},
			{flow("2001:db8::1"), ""},
		}},
		{"out of a name, before drop", config.Policy{Domains: []string{"example.com", "drop:cidr:198.51.100.0/24", "!ip:198.51.100.7", "! CIDR:203.0.113.0/24"}}, []check{
			{flow("192.0.2.1", "example.com"), "example.com"},
			{flow("203.0.113.5", "example.com"), ""},
			{flow("198.51.100.8"), "drop:cidr:198.51.100.0/24"},
			{flow("198.51.100.7"), ""},
		}},
		{"out of a whole app", config.Policy{Apps: []string{"name:curl"}, Domains: []string{"!192.0.2.1"}}, []check{
			{flow("192.0.2.2"), "app"},
			{flow("192.0.2.1"), ""},
		}},
		{"not used with all traffic", config.Policy{AllTraffic: true, Domains: []string{"!192.0.2.1"}}, []check{
			{flow("192.0.2.2"), "all"},
			{flow("192.0.2.1"), "all"},
		}},
		{"for one app", config.Policy{Apps: []string{"[tag=a;route=false]:name:curl"},
			Domains: []string{"app[tag=a]:192.0.2.0/24", "app[tag=a]:!192.0.2.1", "!192.0.2.9"}}, []check{
			{flow("192.0.2.2"), "app[tag=a]:cidr:192.0.2.0/24"},
			{flow("192.0.2.1"), ""},
			{flow("192.0.2.9"), ""},
		}},
	} {
		tc.p.ID, tc.p.Name, tc.p.Enabled, tc.p.Tunnels = 1, "p", true, []string{"t"}
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}, Policies: []config.Policy{tc.p}}
		e := New(c, nil)
		for _, k := range tc.checks {
			if v := e.Decide(k.f); v.Rule != k.rule || v.Matched != (k.rule != "") {
				t.Errorf("%s: %s %v: %+v, want rule %q", tc.name, k.f.Dst, k.f.Names, v, k.rule)
			}
		}
	}
}
