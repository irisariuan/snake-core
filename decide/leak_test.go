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
			Leak: config.Leak{BlockDoT: config.Ptr(true), BlockDoH: config.Ptr(true), BlockQUIC: config.Ptr(true), IPv6: config.LeakIPv6Block, DNSServer: "10.64.0.53"}},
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

func TestEncryptedDNSModes(t *testing.T) {
	mk := func(dot, doh string) *Engine {
		c := config.Default()
		c.BlockDoT, c.BlockDoH = dot, doh
		c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
		c.Policies = []config.Policy{{ID: 1, Name: "browser", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"name:Browser"},
			Leak: config.Leak{BlockDoT: config.Ptr(true), BlockDoH: config.Ptr(true)}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		return New(c, nil)
	}
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	other := config.App{Path: "/usr/bin/curl"}
	dot := func(app config.App) Flow {
		return Flow{App: app, Dst: netip.MustParseAddr("1.1.1.1"), Network: "tcp", Port: 853}
	}
	doh := func(app config.App) Flow {
		return Flow{App: app, Dst: netip.MustParseAddr("8.8.8.8"), Network: "tcp", Port: 443}
	}
	for _, tc := range []struct {
		name     string
		e        *Engine
		f        Flow
		wantRule string
	}{
		{"policy mode, policy app", mk("", ""), dot(browser), "leak:dot"},
		{"policy mode, other app", mk("", ""), dot(other), ""},
		{"always, other app dot", mk(config.BlockAlways, ""), dot(other), "dns:dot"},
		{"always, other app doh", mk("", config.BlockAlways), doh(other), "dns:doh"},
		{"always dot leaves doh", mk(config.BlockAlways, ""), doh(other), ""},
		{"never overrides policy dot", mk(config.BlockNever, ""), dot(browser), ""},
		{"never overrides policy doh", mk("", config.BlockNever), doh(browser), ""},
		{"never dot keeps policy doh", mk(config.BlockNever, ""), doh(browser), "leak:doh"},
	} {
		v := tc.e.Decide(tc.f)
		got := ""
		if v.Action == config.ActionBlock {
			got = v.Rule
		}
		if got != tc.wantRule {
			t.Errorf("%s: rule %q (%+v), want %q", tc.name, got, v, tc.wantRule)
		}
	}
	if why, ok := mk("", "").NoSuchName("Use-Application-DNS.net."); !ok || why != "dns:canary" {
		t.Errorf("canary: %q %v", why, ok)
	}
	if _, ok := mk("", "").NoSuchName("dns.google"); ok {
		t.Error("doh name refused in policy mode")
	}
	if _, ok := mk("", config.BlockAlways).NoSuchName("dns.google"); !ok {
		t.Error("doh name resolved with always")
	}
	c := config.Default()
	c.BlockDoT = "sometimes"
	if err := c.Validate(); err == nil {
		t.Error("bad mode accepted")
	}
}

func TestAllTraffic(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}, {ID: "u", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "sites", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"example.org"}},
		{ID: 2, Name: "browser all", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"name:Browser"}, AllTraffic: true},
		{ID: 3, Name: "fallback", Enabled: true, Tunnels: []string{"u"}, AllTraffic: true, Domains: []string{"!direct.example"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	other := config.App{Path: "/usr/bin/curl"}
	pub := netip.MustParseAddr("93.184.215.14")
	for _, tc := range []struct {
		name   string
		f      Flow
		policy int
		rule   string
	}{
		{"earlier policy wins", Flow{App: browser, Names: []string{"example.org"}, Dst: pub}, 1, "example.org"},
		{"browser takes all", Flow{App: browser, Dst: pub}, 2, "all"},
		{"fallback for others", Flow{App: other, Dst: pub}, 3, "all"},
		{"lookup taken", Flow{App: other, Names: []string{"x.example"}}, 3, "all"},
		{"local network left alone", Flow{App: other, Dst: netip.MustParseAddr("192.168.1.20")}, 0, ""},
		{"exclusion vetoes", Flow{App: other, Names: []string{"direct.example"}, Dst: pub}, 0, ""},
	} {
		v := e.Decide(tc.f)
		if v.Policy != tc.policy || v.Rule != tc.rule {
			t.Errorf("%s: %+v", tc.name, v)
		}
	}
}

func TestMimic(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "home", Type: config.TypeSnakey, Enabled: true}}
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	c.Policies = []config.Policy{{ID: 1, Name: "block", Enabled: true, Action: config.ActionBlock, AllTraffic: true}}
	c.Mimic = &config.Mimic{Router: "k", Tunnel: "home", KillSwitch: true}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	v := New(c, nil).Decide(Flow{App: config.App{Path: "/usr/bin/curl"}, Dst: netip.MustParseAddr("1.2.3.4")})
	if v.Action != config.ActionTunnel || v.Policy != config.MimicPolicyID || !v.KillSwitch || len(v.Tunnels) != 1 || v.PolicyName != "Mimic Home" {
		t.Errorf("%+v", v)
	}
	c.Mimic = &config.Mimic{Router: "k"}
	if v := New(c, nil).Decide(Flow{Dst: netip.MustParseAddr("1.2.3.4")}); v.Action != config.ActionDirect {
		t.Errorf("no tunnel: %+v", v)
	}
	c.Mimic = &config.Mimic{Router: "other"}
	if err := c.Validate(); err == nil {
		t.Error("unsaved router accepted")
	}
}
