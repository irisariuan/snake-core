package config

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestRoutersAndGroups(t *testing.T) {
	// A file of an older version: one router, no groups.
	var c Config
	if err := json.Unmarshal([]byte(`{"version":1,"mode":"connected","router":{"key":"k1","name":"Flat","port":9000},
		"policies":[{"id":1,"name":"p","enabled":true,"router_policy":"Tokyo"}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Router != nil || len(c.Routers) != 1 || c.Routers[0].Key != "k1" || c.Routers[0].Group != OldRouterGroup || c.RouterPort != 9000 {
		t.Fatalf("moved: %+v, routers %+v, port %d", c.Router, c.Routers, c.RouterPort)
	}
	if c.Policies[0].AtRouters["k1"].RouterPolicy != "Tokyo" || c.Routers[0].Policies != nil || c.Policies[0].RouterPolicy != "" {
		t.Fatalf("the policy's router choice was not moved to the router: %+v %+v", c.Routers[0], c.Policies[0])
	}
	if ports := c.RouterPorts(); len(ports) != 1 || ports[0] != 9000 {
		t.Fatalf("ports %v", ports)
	}
	// Saved twice is refused.
	c.Routers = append(c.Routers, Router{Key: "k1", Name: "again"})
	if c.Validate() == nil {
		t.Fatal("a router saved twice was taken")
	}
	c.Routers = []Router{{Key: "k1", Group: " Home ", Policies: map[int]string{1: "Tokyo"}}, {Key: "k2", Group: "Office", Port: 8500, Tags: []string{"5 GHz"}}}
	if err := c.Validate(); err != nil || c.Routers[0].Group != "Home" {
		t.Fatalf("%v, %+v", err, c.Routers)
	}
	if ports := c.RouterPorts(); len(ports) != 3 {
		t.Fatalf("ports %v", ports)
	}
	if r, ok := c.SavedRouter("k2"); !ok || r.Group != "Office" {
		t.Fatal("k2 not found")
	}

	p := Policy{RouterPolicy: "Tokyo", GroupPolicies: map[string]string{"Office": "Work", "Cafe": ""}}
	for group, want := range map[string]string{"Home": "Tokyo", "Office": "Work", "Cafe": "", "": "Tokyo"} {
		if got := p.RouterPolicyFor(group); got != want {
			t.Errorf("group %q: %q, want %q", group, got, want)
		}
	}
	// An older per-group choice moves to the routers of that group.
	c.Routers[0].Policies = nil
	c.Policies = []Policy{{ID: 1, Name: "p", Enabled: true, GroupPolicies: map[string]string{"Office": "Work"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Policies[0].AtRouters["k2"].RouterPolicy != "Work" || c.Policies[0].AtRouters["k1"].Action != "" || c.Policies[0].GroupPolicies != nil {
		t.Fatalf("moved: %+v", c.Policies[0].AtRouters)
	}
	// An older app's router list is the latest word: "" leaves it to the router.
	c.Routers[0].Policies = map[int]string{1: ""}
	c.Routers[1].Policies = map[int]string{1: ""}
	if c.Validate() == nil {
		t.Fatal("a policy with no tunnel and no router policy was taken")
	}
}

func TestSettingsLayers(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "g", Type: TypeWireGuard}, {ID: "f", Type: TypeWireGuard}, {ID: "p", Type: TypeWireGuard}}
	c.Global = Settings{Tunnels: []string{"g"}, KillSwitch: Ptr(true), Leak: Leak{BlockDoT: Ptr(true), DNSServer: "10.0.0.53", IPv6: LeakIPv6Block}}
	c.Folders = []Folder{{Name: "Work", Settings: Settings{Tunnels: []string{"f"}, KillSwitch: Ptr(false), Leak: Leak{BlockQUIC: Ptr(true), DNSServer: DNSAnnounced}}}, {Name: "Off", Off: true}}
	c.Policies = []Policy{
		{ID: 1, Name: "plain", Enabled: true},
		{ID: 2, Name: "work", Enabled: true, Folder: "Work", Leak: Leak{BlockDoT: Ptr(false), IPv6: LeakIPv6Tunnel}},
		{ID: 3, Name: "own", Enabled: true, Folder: "Work", Tunnels: []string{"p"}, KillSwitch: Ptr(true)},
		{ID: 4, Name: "off", Enabled: true, Folder: "Off"},
		{ID: 5, Name: "new folder", Enabled: true, Folder: "Later"},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.Effective(c.Policies[0])
	if p.Tunnels[0] != "g" || !On(p.KillSwitch) || !On(p.Leak.BlockDoT) || p.Leak.Server() != "10.0.0.53" || p.Leak.IPv6 != LeakIPv6Block {
		t.Errorf("global only: %+v", p)
	}
	p = c.Effective(c.Policies[1])
	if p.Tunnels[0] != "f" || On(p.KillSwitch) || On(p.Leak.BlockDoT) || !On(p.Leak.BlockQUIC) || p.Leak.Server() != "" || p.Leak.IPv6 != LeakIPv6Tunnel {
		t.Errorf("folder + policy: %+v", p)
	}
	p = c.Effective(c.Policies[2])
	if p.Tunnels[0] != "p" || !On(p.KillSwitch) {
		t.Errorf("policy wins: %+v", p)
	}
	if c.Effective(c.Policies[3]).Enabled {
		t.Error("folder off left the policy on")
	}
	if len(c.Folders) != 3 || c.Folders[2].Name != "Later" {
		t.Errorf("folders: %+v", c.Folders)
	}
	// Policies keep their own (unset) values: the file is not rewritten.
	if c.Policies[0].KillSwitch != nil || len(c.Policies[0].Tunnels) != 0 {
		t.Error("policy changed in place")
	}
}

// Removing a tunnel unlinks the routers that ended at it and other_dns.
func TestRemovedTunnelUnlinks(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "new", Type: TypeSnakey}}
	c.Routers = []Router{{Key: "k", Tunnel: "snakey"}, {Key: "j", Tunnel: "new"}}
	c.OtherDNS = "snakey"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Routers[0].Tunnel != "" || c.Routers[1].Tunnel != "new" || c.OtherDNS != "" {
		t.Fatalf("routers %+v, other_dns %q", c.Routers, c.OtherDNS)
	}
}

// No two tunnels of one type share a name (case and spaces aside); a
// file from before that rule gets numbers on load.
func TestTunnelNames(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{
		{ID: "a", Name: "Tokyo", Type: TypeWireGuard},
		{ID: "b", Name: "Tokyo", Type: TypeSnakey},
		{ID: "c", Name: " tokyo ", Type: TypeWireGuard},
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tokyo (WireGuard)") {
		t.Fatalf("Validate: %v", err)
	}
	c.Tunnels = append(c.Tunnels, Tunnel{ID: "d", Name: "Tokyo 2", Type: TypeWireGuard})
	c.RenameDuplicateTunnels()
	var got []string
	for _, tu := range c.Tunnels {
		got = append(got, tu.Label())
	}
	want := []string{"Tokyo (WireGuard)", "Tokyo (Snakey)", "tokyo 3 (WireGuard)", "Tokyo 2 (WireGuard)"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A deleted tunnel leaves the policies and settings that used it; a
// policy left with none says its tunnel was deleted.
func TestDeletedTunnelLeavesPolicies(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "tokyo", Name: "Tokyo", Type: TypeWireGuard}}
	c.Global.Tunnels = []string{"snakey", "tokyo"}
	c.Policies = []Policy{
		{ID: 1, Name: "two", Enabled: true, Tunnels: []string{"snakey", "tokyo"}, Domains: []string{"a.example"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Policies[0].Tunnels, []string{"tokyo"}) || !slices.Equal(c.Global.Tunnels, []string{"tokyo"}) {
		t.Fatalf("policy %v, global %v", c.Policies[0].Tunnels, c.Global.Tunnels)
	}
	c.Global.Tunnels = nil
	c.Policies = append(c.Policies, Policy{ID: 2, Name: "Claude", Enabled: true, Tunnels: []string{"snakey"}, Apps: []string{"name:claude"}})
	if err := c.Validate(); err == nil || err.Error() != `the tunnel "snakey" was deleted, but the policy "Claude" still uses it: choose another tunnel for the policy` {
		t.Fatalf("Validate: %v", err)
	}
}

// Alone, a policy goes through another router or a profile is linked to
// one, so the device knows when it is at a saved router. The policies
// that say nothing about that router keep their own tunnels.
func TestPlaceOfAlone(t *testing.T) {
	own := Policy{}
	chosen := Policy{AtRouters: map[string]Place{"home": {Action: PlaceRouterDecides}}}
	via := Policy{Action: ActionVia, Via: "home"}
	for _, c := range []struct {
		mode string
		p    Policy
		want string
	}{
		{ModeIsolated, own, ActionTunnel},
		{ModeConnected, own, PlaceRouterDecides},
		{ModeIsolated, chosen, PlaceRouterDecides},
		{ModeIsolated, via, PlaceRouterDecides},
		{ModeIsolated, Policy{Action: ActionDirect}, ActionDirect},
	} {
		if got := (&Config{Mode: c.mode}).PlaceOf(c.p, "home"); got.Action != c.want {
			t.Errorf("%s %+v: %q, want %q", c.mode, c.p, got.Action, c.want)
		}
	}
}

// Folders in folders: settings come from the innermost folder out, then
// the global settings; an outer folder that is off turns all inside off.
func TestNestedFolders(t *testing.T) {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "g", Type: TypeWireGuard}, {ID: "o", Type: TypeWireGuard}}
	c.Global = Settings{Tunnels: []string{"g"}, KillSwitch: Ptr(false), Leak: Leak{BlockDoT: Ptr(true)}}
	c.Folders = []Folder{
		{Name: "Inner", Parent: "Outer", Settings: Settings{Leak: Leak{BlockQUIC: Ptr(true)}}},
		{Name: "Outer", Settings: Settings{Tunnels: []string{"o"}, KillSwitch: Ptr(true)}},
		{Name: "Gone", Parent: "Deleted"},
	}
	c.Policies = []Policy{{ID: 1, Name: "deep", Enabled: true, Folder: "Inner"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.Effective(c.Policies[0])
	if p.Tunnels[0] != "o" || !On(p.KillSwitch) || !On(p.Leak.BlockQUIC) || !On(p.Leak.BlockDoT) {
		t.Errorf("nested: %+v", p)
	}
	if c.Folders[2].Parent != "" {
		t.Error("a missing parent was kept")
	}
	c.Folders[1].Off = true
	if c.Effective(c.Policies[0]).Enabled {
		t.Error("outer folder off left the policy on")
	}
	c.Folders[1].Off = false
	c.Folders[1].Parent = "Inner"
	if c.Validate() == nil {
		t.Error("folders inside each other were taken")
	}
}

func TestPolicySelection(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "p", Action: ActionDirect, AllTraffic: true}}
	for in, want := range map[string]string{"": "", SelectPriority: "", SelectLatency: SelectLatency, SelectSpeed: SelectSpeed, SelectBalanced: SelectBalanced} {
		c.Policies[0].Selection = in
		if err := c.Validate(); err != nil || c.Policies[0].Selection != want {
			t.Errorf("%q: %q %v", in, c.Policies[0].Selection, err)
		}
	}
	c.Policies[0].Selection = "any"
	if c.Validate() == nil {
		t.Error("an unknown one was taken")
	}
}

func TestPolicyCountry(t *testing.T) {
	c := Default()
	c.Policies = []Policy{{ID: 1, Name: "p", Action: ActionDirect, AllTraffic: true, Country: " jp"}}
	if err := c.Validate(); err != nil || c.Policies[0].Country != "JP" {
		t.Errorf("%q: %v", c.Policies[0].Country, err)
	}
	for _, bad := range []string{"Japan", "J", "J1", "日本", " "} {
		c.Policies[0].Country = bad
		if err := c.Validate(); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

// How the DNS server is asked belongs to the server: a level that names
// its own server does not take the other's certificate name.
func TestEncryptedDNS(t *testing.T) {
	leak := func(server, over, name, path string) Leak {
		return Leak{DNSServer: server, DNSProtocol: over, DNSTLSName: name, DNSDoHPath: path}
	}
	base := leak("192.0.2.53", DNSOverHTTPS, "dns.example", "/q")
	for _, c := range []struct {
		own  Leak
		want Resolver
	}{
		{Leak{BlockDoT: Ptr(true)}, Resolver{Over: DNSOverHTTPS, Addr: netip.MustParseAddr("192.0.2.53"), Name: "dns.example", Path: "/q"}},
		{leak("9.9.9.9", "", "", ""), Resolver{}},
		{leak(DNSAnnounced, "", "", ""), Resolver{}},
		{leak("9.9.9.9", DNSOverTLS, "", ""), Resolver{Over: DNSOverTLS, Addr: netip.MustParseAddr("9.9.9.9"), Name: "dns.quad9.net", Path: ""}},
		{leak("1.1.1.1", DNSOverHTTPS, "", ""), Resolver{Over: DNSOverHTTPS, Addr: netip.MustParseAddr("1.1.1.1"), Name: "cloudflare-dns.com", Path: "/dns-query"}},
	} {
		if got := c.own.Over(base).Encrypted(); got != c.want {
			t.Errorf("%+v: %+v, want %+v", c.own, got, c.want)
		}
	}
	for _, c := range []struct {
		l  Leak
		ok bool
	}{
		{base, true},
		{leak("2001:db8::53", DNSOverTLS, "2001:db8::53", ""), true},
		{leak("192.0.2.53", DNSPlain, "", ""), true},
		{leak("192.0.2.53", DNSOverTLS, "", ""), false}, // no name
		{leak("", DNSOverTLS, "dns.example", ""), false},
		{leak(DNSAnnounced, DNSOverTLS, "dns.example", ""), false},
		{leak("9.9.9.9", "doq", "", ""), false},
		{leak("192.0.2.53", DNSOverHTTPS, "https://dns.example", ""), false},
		{leak("192.0.2.53", DNSOverHTTPS, "dns.example/x@y", ""), false},
		{leak("192.0.2.53", DNSOverHTTPS, "dns.example", "q"), false},
		{leak("192.0.2.53", DNSOverHTTPS, "dns.example", "/dns-query{?dns}"), false},
	} {
		cfg := Default()
		cfg.Global.Leak = c.l
		if err := cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.l, err)
		}
	}
}
