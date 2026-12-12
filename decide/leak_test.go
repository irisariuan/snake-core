package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

func TestLeakProtection(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "browser", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"name:Browser"},
			Leak: config.Leak{BlockDoT: true, BlockDoH: true, BlockQUIC: true, IPv6: config.LeakIPv6Block, DNSServer: "10.64.0.53"}},
		{ID: 2, Name: "sites", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"example.org"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	other := config.App{Path: "/usr/bin/curl"}
	v4 := netip.MustParseAddr("93.184.215.14")
	for _, tc := range []struct {
		app   config.App
		f     Flow
		want  string // rule
		block bool
	}{
		{browser, Flow{Dst: v4, Network: "tcp", Port: 853}, "leak:dot", true},
		{browser, Flow{Dst: v4, Network: "udp", Port: 853}, "leak:dot", true},
		{browser, Flow{Dst: v4, Network: "udp", Port: 443}, "leak:quic", true},
		{browser, Flow{Dst: v4, Network: "tcp", Port: 443}, "app", false},
		{browser, Flow{Dst: netip.MustParseAddr("1.1.1.1"), Network: "tcp", Port: 443}, "leak:doh", true},
		{browser, Flow{Dst: v4, Names: []string{"chrome.cloudflare-dns.com"}, Network: "tcp", Port: 443}, "leak:doh", true},
		{browser, Flow{Dst: netip.MustParseAddr("2001:db8::1"), Network: "tcp", Port: 443}, "leak:ipv6", true},
		// Other apps are not covered by the browser policy's protection.
		{other, Flow{Dst: v4, Network: "tcp", Port: 853}, "", false},
		{other, Flow{Dst: netip.MustParseAddr("1.1.1.1"), Network: "tcp", Port: 443}, "", false},
		// A name lookup is never refused by it.
		{browser, Flow{Names: []string{"dns.google"}}, "app", false},
	} {
		tc.f.App = tc.app
		v := e.Decide(tc.f)
		if (v.Action == config.ActionBlock) != tc.block || v.Rule != tc.want {
			t.Errorf("%s %+v: got %s %q, want block %v rule %q", tc.app.Path, tc.f, v.Action, v.Rule, tc.block, tc.want)
		}
	}
	if v := e.Decide(Flow{App: browser, Dst: v4, Network: "tcp", Port: 443}); v.DNSServer != "10.64.0.53" {
		t.Errorf("dns server: %q", v.DNSServer)
	}
	bad := *c
	bad.Policies = []config.Policy{{ID: 1, Name: "x", Enabled: true, Tunnels: []string{"t"}, Leak: config.Leak{IPv6: "maybe"}}}
	if bad.Validate() == nil {
		t.Error("ipv6 maybe accepted")
	}
	bad.Policies[0].Leak = config.Leak{DNSServer: "dns.example"}
	if bad.Validate() == nil {
		t.Error("a DNS server name accepted")
	}
}
