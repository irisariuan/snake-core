package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

// drop[...] rules written for a router: the timed ones block, the ones
// that switch a block are left out and reported.
func TestDropOptions(t *testing.T) {
	for _, tc := range []struct {
		domains     []string
		rule        string // for www.example.com, "" for not matched
		unsupported int
	}{
		{[]string{"drop:example.com"}, "drop:example.com", 0},
		{[]string{"drop[ttl=10m]:example.com"}, "drop[ttl=10m]:example.com", 0},
		{[]string{"drop[ttl=-1]:example.com"}, "drop[ttl=-1]:example.com", 0},
		{[]string{"drop[share=global]:example.com", "www.example.com"}, "drop[share=global]:example.com", 0},
		{[]string{"drop[onlookup=1;type=reject]:example.com"}, "drop[onlookup=1;type=reject]:example.com", 0},
		{[]string{"drop[ttl=10m]:example.com", "!www.example.com"}, "", 0},
		{[]string{"drop[ttl=10m;type=pretend]:example.com"}, "drop[ttl=10m;type=pretend]:example.com", 1},
		{[]string{"drop[type=pretend]:cidr:192.0.2.1", "example.com"}, "example.com", 1},
		// Left out, it does not get in the way of the other rules.
		{[]string{"drop[ttl=-1;set=0]:example.com", "example.com"}, "example.com", 1},
		{[]string{"drop[ttl=-1;set=toggle]:example.com", "drop[type=pretend]:example.org"}, "", 2},
		{[]string{"drop[type=pretend]:asn:1", "example.com"}, "example.com", 1},
		{[]string{"app:(name:x):drop[type=pretend]:example.org", "example.com"}, "example.com", 1},
	} {
		p := config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: tc.domains}
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}, Policies: []config.Policy{p}}
		e := New(c, nil)
		v := e.Decide(Flow{Names: []string{"www.example.com"}, Network: "tcp", Port: 443})
		drop := len(tc.rule) > 4 && tc.rule[:4] == "drop"
		if v.Rule != tc.rule || v.Matched != (tc.rule != "") || drop != (v.Action == config.ActionBlock) {
			t.Errorf("%v: %+v", tc.domains, v)
		}
		if len(e.Unsupported) != tc.unsupported {
			t.Errorf("%v: %v", tc.domains, e.Unsupported)
		}
	}
}

// A left-out drop rule still makes the policy one for every app, for its
// leak protection.
func TestLeftOutDropKeepsLeakProtection(t *testing.T) {
	on := true
	p := config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"[tag=x;route=false]:name:curl"},
		Domains: []string{"drop[ttl=-1;set=toggle]:example.org"}, Leak: config.Leak{BlockQUIC: &on}}
	c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}, Policies: []config.Policy{p}}
	if v := New(c, nil).Decide(Flow{App: config.App{Path: "/usr/bin/other"}, Names: []string{"example.com"}, Network: "udp", Port: 443}); v.Rule != "leak:quic" {
		t.Errorf("%+v", v)
	}
}

// asn: rules are reported, once a policy, while no ranges are known.
func TestASNReported(t *testing.T) {
	c := &config.Config{Version: 1, Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, ASNs: []int{13335, 15169}, Domains: []string{"drop:asn:1"}}}}
	if u := New(c, nil).Unsupported; len(u) != 1 {
		t.Error(u)
	}
	if u := New(c, func(int) []netip.Prefix { return nil }).Unsupported; len(u) != 0 {
		t.Error(u)
	}
}
