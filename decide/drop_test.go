package decide

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

// drop[...] rules block, set=0 ends a block, and what the device does not
// do is reported.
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
		{[]string{"drop[ttl=10m;type=pretend]:example.com"}, "drop[ttl=10m;type=pretend]:example.com", 0},
		{[]string{"drop[type=pretend]:cidr:192.0.2.1", "example.com"}, "example.com", 0},
		{[]string{"example.com", "drop:or:(x.example, example.com)"}, "drop:or:(x.example, example.com)", 0},
		{[]string{"example.com", "drop:or:(", "x.example,", "example.com", ")"}, "drop:or:(\nx.example,\nexample.com\n)", 0},
		{[]string{"drop[ttl=10m]:and:(~exam, not:x.example)"}, "drop[ttl=10m]:and:(~exam, not:x.example)", 0},
		{[]string{"example.com", "drop:and:(~exam, not:www.example.com)"}, "example.com", 0},
		{[]string{"app:(name:x):drop:or:(a.example, b.example)", "example.com"}, "example.com", 0},
		{[]string{"drop[share=kids]:example.com"}, "drop[share=kids]:example.com", 1},
		// Top to bottom, and a rule that says nothing does not get in the
		// way of the others.
		{[]string{"drop[ttl=-1;set=0]:example.com", "example.com"}, "example.com", 0},
		{[]string{"drop[ttl=-1]:example.com", "drop[ttl=-1;set=0]:=www.example.com", "example.com"}, "example.com", 0},
		{[]string{"drop[ttl=-1;set=0]:=www.example.com", "drop[ttl=-1]:example.com"}, "drop[ttl=-1]:example.com", 0},
		{[]string{"drop[type=pretend]:asn:1", "example.com"}, "example.com", 1},
		{[]string{"app:(name:x):drop[type=pretend]:example.org", "example.com"}, "example.com", 0},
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

// A drop[...] rule makes the policy one for every app, for its
// leak protection.
func TestDropOptionsKeepLeakProtection(t *testing.T) {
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
	c := &config.Config{Version: 1, Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, ASNs: []int{13335, 15169},
		Domains: []string{"drop:asn:1", "app:(name:x):asn:2", "app:(name:x):asn:1"}}}}
	want := "p: asn:1, asn:2, asn:13335, asn:15169: not applied until the address list is downloaded"
	none := New(c, nil)
	if u := none.Unsupported; len(u) != 1 || u[0] != want {
		t.Error(u)
	}
	if a := none.ASNs; !slices.Equal(a, []int{1, 2, 13335, 15169}) {
		t.Error(a)
	}
	some := New(c, func(n int) *Prefixes {
		if n == 2 {
			return nil
		}
		return NewPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	})
	if u := some.Unsupported; len(u) != 1 || !strings.HasPrefix(u[0], "p: asn:2: ") {
		t.Error(u)
	}
	if v := some.Decide(Flow{Dst: netip.MustParseAddr("192.0.2.1")}); v.Action != config.ActionBlock || v.Rule != "drop:asn:1" {
		t.Errorf("%+v", v)
	}
}

func TestPrefixes(t *testing.T) {
	var all []netip.Prefix
	for _, p := range []string{"203.0.113.0/24", "0.0.0.0/0", "::/0", "192.168.0.0/16", "8.0.0.0/8", "8.8.8.0/24", "8.8.8.0/25",
		"2001:db8::/32", "2001:db8:1::/48", "10.1.0.0/16", "9.9.9.9/32", "64.0.0.0/3", "fd00::/8"} {
		all = append(all, netip.MustParsePrefix(p))
	}
	s := NewPrefixes(all)
	if s.Len() != 4 {
		t.Errorf("%v", s.list)
	}
	for a, want := range map[string]bool{"203.0.113.255": true, "203.0.114.0": false, "203.0.112.255": false, "8.8.8.200": true, "8.255.0.1": true,
		"9.9.9.9": true, "9.9.9.10": false, "2001:db8:ffff::1": true, "2001:db9::": false, "0.0.0.0": false, "192.168.1.1": false, "ff00::": false} {
		if got := s.Contains(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	if NewPrefixes(all[1:4]) != nil {
		t.Error("nothing usable left, but not nil")
	}
}

// type= of the rule, else the policy's setting; leak protection refuses.
func TestDropMode(t *testing.T) {
	on := true
	for _, tc := range []struct {
		mode, rule string
		pretend    bool
	}{
		{"", "drop:example.com", false},
		{"pretend", "drop:example.com", true},
		{"pretend", "drop[type=reject]:example.com", false},
		{"", "drop[type=pretend]:example.com", true},
		{"", "drop[ttl=5m;type=pretend]:example.com", true},
		{"pretend", "drop[ttl=5m]:example.com", true},
		{"", "drop[type=pretend]:cidr:192.0.2.0/24", true},
		{"pretend", "drop[type=reject]:cidr:192.0.2.0/24", false},
		{"", "if:other.example;then:route:example.com;else:drop[type=pretend]:example.com", true},
	} {
		p := config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: []string{tc.rule}, DropMode: tc.mode, Leak: config.Leak{BlockQUIC: &on}}
		c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}}, Policies: []config.Policy{p}}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", tc.rule, err)
			continue
		}
		f := Flow{Names: []string{"example.com"}, Dst: netip.MustParseAddr("192.0.2.1"), Network: "tcp", Port: 443, Sessions: NewSessions(), Opening: true}
		if v := New(c, nil).Decide(f); v.Action != config.ActionBlock || v.Pretend != tc.pretend {
			t.Errorf("%q %s: %+v", tc.mode, tc.rule, v)
		}
		f.Network = "udp"
		if v := New(c, nil).Decide(f); v.Rule != "leak:quic" || v.Pretend {
			t.Errorf("leak protection: %+v", v)
		}
	}
	c := &config.Config{Version: 1, Policies: []config.Policy{{ID: 1, Name: "p", DropMode: "maybe"}}}
	if c.Validate() == nil {
		t.Error("an unknown mode is accepted")
	}
}
