package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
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
	look := func(name string) Flow { return Flow{App: other, Names: []string{name}, Lookup: true} }
	if v, ok := mk("", "").NoSuchName(look("Use-Application-DNS.net.")); !ok || v.Rule != "dns:canary" {
		t.Errorf("canary: %+v %v", v, ok)
	}
	if _, ok := mk("", "").NoSuchName(look("dns.google")); ok {
		t.Error("doh name refused in policy mode")
	}
	if _, ok := mk("", config.BlockAlways).NoSuchName(look("dns.google")); !ok {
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
		{ID: 3, Name: "fallback", Enabled: true, Tunnels: []string{"u"}, AllTraffic: true, Domains: []string{"!direct.example", "drop:ads.example"}, CIDRs: []string{"192.0.2.0/24"}, Lists: []string{"l"}},
	}
	c.RuleLists = []config.RuleList{{Name: "l", Domains: []string{"drop:listed.example"}}}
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
		{"the network here left alone", Flow{App: other, Dst: netip.MustParseAddr("192.168.1.20"), Near: true}, 0, ""},
		{"a private network elsewhere", Flow{App: other, Dst: netip.MustParseAddr("192.168.1.20")}, 3, "all"},
		{"a private IPv6 network elsewhere", Flow{App: other, Dst: netip.MustParseAddr("fd12::1")}, 3, "all"},
		{"an address of the internet on the network here", Flow{App: other, Dst: pub, Near: true}, 3, "all"},
		{"link-local", Flow{App: other, Dst: netip.MustParseAddr("169.254.1.1")}, 0, ""},
		{"link-local, IPv6", Flow{App: other, Dst: netip.MustParseAddr("fe80::1%en0")}, 0, ""},
		{"multicast", Flow{App: other, Dst: netip.MustParseAddr("224.0.0.251")}, 0, ""},
		{"broadcast", Flow{App: other, Dst: netip.MustParseAddr("255.255.255.255")}, 0, ""},
		{"exclusion not used", Flow{App: other, Names: []string{"direct.example"}, Dst: pub}, 3, "all"},
		{"drop not used", Flow{App: other, Names: []string{"ads.example"}, Dst: pub}, 3, "all"},
		{"list not used", Flow{App: other, Names: []string{"listed.example"}, Dst: pub}, 3, "all"},
	} {
		v := e.Decide(tc.f)
		if v.Policy != tc.policy || v.Rule != tc.rule {
			t.Errorf("%s: %+v", tc.name, v)
		}
	}
}

func TestPlaces(t *testing.T) {
	c := config.Default()
	c.Mode = config.ModeConnected
	c.Tunnels = []config.Tunnel{{ID: "own", Type: config.TypeWireGuard, Enabled: true}, {ID: "tohome", Type: config.TypeSnakey, Enabled: true}}
	c.Routers = []config.Router{{Key: "H", Name: "Home", Tunnel: "tohome"}, {Key: "O", Name: "Office"}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "via home", Enabled: true, Action: config.ActionVia, Via: "H", Tunnels: []string{"own"}, Domains: []string{"via.example"}},
		{ID: 2, Name: "via home strict", Enabled: true, Action: config.ActionVia, Via: "H", ViaFallback: config.FallbackBlock, Domains: []string{"strict.example"}},
		{ID: 3, Name: "places", Enabled: true, Tunnels: []string{"own"}, KillSwitch: config.Ptr(true), Domains: []string{"places.example"},
			AtRouters:    map[string]config.Place{"H": {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo"}},
			OtherRouters: config.Place{Action: config.ActionVia, Via: "H"}},
		{ID: 4, Name: "plain", Enabled: true, Tunnels: []string{"own"}, Domains: []string{"plain.example"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	ask := func(name, at string) Verdict { return e.Decide(Flow{Names: []string{name}, At: at}) }
	for _, tc := range []struct {
		name, at string
		action   string
		tunnels  []string
		kill     bool
		extra    string
	}{
		{"via.example", "", config.ActionTunnel, []string{"tohome", "own"}, false, "via Home"},
		{"via.example", "H", config.ActionDirect, nil, false, "at Home: the router routes it"},
		{"via.example", "O", config.ActionTunnel, []string{"tohome", "own"}, false, "unset at Office: as away"},
		{"strict.example", "", config.ActionTunnel, []string{"tohome"}, true, "fallback block"},
		{"places.example", "", config.ActionTunnel, []string{"own"}, true, "away: own tunnels"},
		{"places.example", "H", config.ActionRouter, nil, true, "Tokyo"},
		{"places.example", "O", config.ActionTunnel, []string{"tohome", "own"}, true, "other routers: via Home"},
		{"plain.example", "O", config.ActionDirect, nil, false, "unset tunnel policy at a router: router decides"},
	} {
		v := ask(tc.name, tc.at)
		if v.Action != tc.action || len(v.Tunnels) != len(tc.tunnels) || v.KillSwitch != tc.kill {
			t.Errorf("%s at %q (%s): %+v", tc.name, tc.at, tc.extra, v)
			continue
		}
		for i := range tc.tunnels {
			if v.Tunnels[i] != tc.tunnels[i] {
				t.Errorf("%s at %q: tunnels %v", tc.name, tc.at, v.Tunnels)
			}
		}
		if tc.action == config.ActionRouter && v.RouterPolicy != "Tokyo" {
			t.Errorf("router policy %q", v.RouterPolicy)
		}
	}
	if v := ask("via.example", "O"); v.Via != "Home" || v.Place != "Office" {
		t.Errorf("names: %+v", v)
	}
	bad := *c
	bad.Policies = []config.Policy{{ID: 1, Name: "x", Enabled: true, Action: config.ActionVia, Via: "nowhere", Tunnels: []string{"own"}}}
	if err := bad.Validate(); err == nil {
		t.Error("via an unsaved router accepted")
	}
	bad.Policies = []config.Policy{{ID: 1, Name: "x", Enabled: true, Tunnels: []string{"own"}, OtherRouters: config.Place{Action: config.PlaceRouterPolicy}}}
	if err := bad.Validate(); err == nil {
		t.Error("router policy without a name accepted")
	}
}

// A policy or folder that chose for itself wins over the device-wide
// modes; a value without that mark does not, as before.
func TestEncryptedDNSOwnChoice(t *testing.T) {
	yes, no := config.Ptr(true), config.Ptr(false)
	mk := func(mode string, edit func(c *config.Config, app, sites *config.Policy)) *Engine {
		c := config.Default()
		c.BlockDoT, c.BlockDoH = mode, mode
		c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
		c.Folders = []config.Folder{{Name: "F"}}
		c.Policies = []config.Policy{
			{ID: 1, Name: "browser", Enabled: true, Folder: "F", Tunnels: []string{"t"}, Apps: []string{"name:Browser"}, Domains: []string{"example.com"}},
			{ID: 2, Name: "sites", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"dns.google", "use-application-dns.net"}},
		}
		edit(c, &c.Policies[0], &c.Policies[1])
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		return New(c, nil)
	}
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	other := config.App{Path: "/usr/bin/curl"}
	dot := func(app config.App, names ...string) Flow {
		return Flow{App: app, Names: names, Dst: netip.MustParseAddr("8.8.8.8"), Network: "tcp", Port: 853}
	}
	doh := func(app config.App, names ...string) Flow {
		f := dot(app, names...)
		f.Port = 443
		return f
	}
	type edit = func(c *config.Config, app, sites *config.Policy)
	allow := config.Leak{BlockDoT: no, OwnDoT: true, BlockDoH: no, OwnDoH: true}
	block := config.Leak{BlockDoT: yes, OwnDoT: true, BlockDoH: yes, OwnDoH: true}
	for _, tc := range []struct {
		name string
		mode string
		edit edit
		f    Flow
		want string // the rule that refuses it
	}{
		{"unmarked off does not win", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = config.Leak{BlockDoT: no} }, dot(browser), "dns:dot"},
		{"unmarked on does not win", config.BlockNever, func(_ *config.Config, a, _ *config.Policy) { a.Leak = config.Leak{BlockDoT: yes} }, dot(browser), ""},
		{"own off wins for the app", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = allow }, dot(browser), ""},
		{"own off wins for doh", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = allow }, doh(browser), ""},
		{"own off leaves other apps", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = allow }, dot(other), "dns:dot"},
		{"own off of dot leaves doh", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = config.Leak{BlockDoT: no, OwnDoT: true} }, doh(browser), "dns:doh"},
		{"own on wins", config.BlockNever, func(_ *config.Config, a, _ *config.Policy) { a.Leak = block }, doh(browser), "leak:doh"},
		{"own on leaves other apps", config.BlockNever, func(_ *config.Config, a, _ *config.Policy) { a.Leak = block }, doh(other), ""},
		{"the folder's own off", config.BlockAlways, func(c *config.Config, _, _ *config.Policy) { c.Folders[0].Leak = allow }, dot(browser), ""},
		{"the policy wins over its folder", config.BlockAlways, func(c *config.Config, a, _ *config.Policy) { c.Folders[0].Leak, a.Leak = allow, block }, dot(browser), "leak:dot"},
		{"an unmarked policy value leaves it to the folder", config.BlockAlways, func(c *config.Config, a, _ *config.Policy) {
			c.Folders[0].Leak, a.Leak = allow, config.Leak{BlockDoT: yes}
		}, dot(browser), ""},
		{"a mark in the global settings means nothing", config.BlockAlways, func(c *config.Config, _, _ *config.Policy) { c.Global.Leak = allow }, dot(browser), "dns:dot"},
		{"no apps: what it takes", config.BlockAlways, func(_ *config.Config, _, s *config.Policy) { s.Leak = allow }, dot(other, "dns.google"), ""},
		{"no apps: not the rest", config.BlockAlways, func(_ *config.Config, _, s *config.Policy) { s.Leak = allow }, dot(other), "dns:dot"},
	} {
		v := mk(tc.mode, tc.edit).Decide(tc.f)
		got := ""
		if v.Action == config.ActionBlock {
			got = v.Rule
		}
		if got != tc.want {
			t.Errorf("%s: %+v, want %q", tc.name, v, tc.want)
		}
	}
	const canary = "use-application-dns.net"
	off := func(l *config.Leak) { l.DoHCanary = no }
	for _, tc := range []struct {
		name string
		mode string
		edit edit
		app  config.App
		look string
		want string // the policy that answers "no such name"
	}{
		{"the device's canary", "", func(*config.Config, *config.Policy, *config.Policy) {}, browser, canary, allApps},
		{"off for the app", "", func(_ *config.Config, a, _ *config.Policy) { off(&a.Leak) }, browser, canary, ""},
		{"off for the app, another app", "", func(_ *config.Config, a, _ *config.Policy) { off(&a.Leak) }, other, canary, allApps},
		{"off in the folder", "", func(c *config.Config, _, _ *config.Policy) { off(&c.Folders[0].Leak) }, browser, canary, ""},
		{"off in the global settings means nothing", "", func(c *config.Config, _, _ *config.Policy) { off(&c.Global.Leak) }, browser, canary, allApps},
		{"on for the app, off for the device", "", func(c *config.Config, a, _ *config.Policy) { c.DoHCanary, a.Leak.DoHCanary = no, yes }, browser, canary, "browser"},
		{"on for the app, off for the device, another app", "", func(c *config.Config, a, _ *config.Policy) { c.DoHCanary, a.Leak.DoHCanary = no, yes }, other, canary, ""},
		{"no apps: the name it takes", "", func(_ *config.Config, _, s *config.Policy) { off(&s.Leak) }, other, canary, ""},
		{"no apps: not the rest", "", func(_ *config.Config, _, s *config.Policy) { off(&s.Leak) }, other, "mask.icloud.com", allApps},
		{"allowed DoH resolves", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = allow }, browser, "chrome.cloudflare-dns.com", ""},
		{"allowed DoH, another app", config.BlockAlways, func(_ *config.Config, a, _ *config.Policy) { a.Leak = allow }, other, "chrome.cloudflare-dns.com", allApps},
	} {
		v, ok := mk(tc.mode, tc.edit).NoSuchName(Flow{App: tc.app, Names: []string{tc.look}, Lookup: true})
		if ok != (tc.want != "") || v.PolicyName != tc.want {
			t.Errorf("%s: %+v %v, want %q", tc.name, v, ok, tc.want)
		}
	}
}

// ownRig is an engine with one tunnel, "t".
func ownRig(t *testing.T, set func(*config.Config), pols ...config.Policy) *Engine {
	t.Helper()
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Folders = []config.Folder{{Name: "F"}}
	c.Policies = pols
	set(c)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return New(c, nil)
}

func TestEncryptedDNSOwnChoiceOrder(t *testing.T) {
	yes, no := config.Ptr(true), config.Ptr(false)
	allow := config.Leak{BlockDoT: no, OwnDoT: true, BlockDoH: no, OwnDoH: true, DoHCanary: no}
	block := config.Leak{BlockDoT: yes, OwnDoT: true, BlockDoH: yes, OwnDoH: true, DoHCanary: yes}
	both := func(mode string) func(*config.Config) {
		return func(c *config.Config) { c.BlockDoT, c.BlockDoH = mode, mode }
	}
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	app := func(id int, action string, l config.Leak, sites ...string) config.Policy {
		p := config.Policy{ID: id, Name: "app", Enabled: true, Action: action, Apps: []string{"name:Browser"}, Domains: sites, Leak: l}
		if action == config.ActionTunnel {
			p.Tunnels = []string{"t"}
		}
		return p
	}
	all := func(id int, l config.Leak) config.Policy {
		return config.Policy{ID: id, Name: "all", Enabled: true, Tunnels: []string{"t"}, AllTraffic: true, Leak: l}
	}
	off := func(p config.Policy) config.Policy { p.Enabled = false; return p }
	const doh, canary = "dns.google", "use-application-dns.net"
	for _, tc := range []struct {
		name   string
		e      *Engine
		action string // for port 853
		look   string
		none   bool // "no such name"
	}{
		{"an own block without a tunnel is not undone by a later policy",
			ownRig(t, both(config.BlockAlways), app(1, direct, block, "example.com"), all(2, allow)), refuse, doh, true},
		{"nor its canary",
			ownRig(t, both(config.BlockAlways), app(1, direct, block, "example.com"), all(2, allow)), refuse, canary, true},
		{"allowed through the tunnel", ownRig(t, both(config.BlockAlways), all(2, allow)), tun, doh, false},
		{"allowed directly", ownRig(t, both(config.BlockAlways), app(1, direct, allow)), direct, doh, false},
		{"a policy that takes it and chose nothing ends the search",
			ownRig(t, both(config.BlockAlways), app(1, tun, config.Leak{}), all(2, allow)), refuse, canary, true},
		{"a policy that is off chooses nothing",
			ownRig(t, both(config.BlockAlways), off(app(1, tun, allow))), refuse, canary, true},
		{"nor one switched off that a profile not running has", ownRig(t, func(c *config.Config) {
			both(config.BlockAlways)(c)
			c.ProfileSwitches = true
			c.Profiles = []config.Profile{{ID: 1, Name: "P", Policies: []int{1}}}
		}, off(app(1, tun, allow))), refuse, canary, true},
		{"nor one outside the profile", ownRig(t, func(c *config.Config) {
			both(config.BlockAlways)(c)
			c.ProfileSwitches, c.ProfilePick = true, 1
			c.Profiles = []config.Profile{{ID: 1, Name: "P", Policies: []int{}}}
		}, app(1, tun, allow)), refuse, canary, true},
		{"site rules of an app do not speak for the whole app",
			ownRig(t, both(config.BlockAlways), config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"name:Mail"}, Domains: []string{"app:(name:Browser):example.com"}, Leak: allow}),
			refuse, canary, true},
		{"never leaves out a global block", ownRig(t, func(c *config.Config) {
			both(config.BlockNever)(c)
			c.Global.Leak = config.Leak{BlockDoT: yes, BlockDoH: yes}
		}, app(1, tun, config.Leak{})), tun, doh, false},
		{"and a folder's", ownRig(t, func(c *config.Config) {
			both(config.BlockNever)(c)
			c.Folders[0].Leak = config.Leak{BlockDoT: yes, BlockDoH: yes}
			c.Policies[0].Folder = "F"
		}, app(1, tun, config.Leak{})), tun, doh, false},
	} {
		if v := tc.e.Decide(Flow{App: browser, Dst: netip.MustParseAddr("8.8.8.8"), Network: "tcp", Port: 853}); v.Action != tc.action {
			t.Errorf("%s: %+v, want %s", tc.name, v, tc.action)
		}
		if v, no := tc.e.NoSuchName(Flow{App: browser, Names: []string{tc.look}, Lookup: true}); no != tc.none {
			t.Errorf("%s: %s: %+v %v, want %v", tc.name, tc.look, v, no, tc.none)
		}
	}
	// A policy without apps: its own block of what it takes stays, and a
	// drop counts as taking.
	site := func(rule string, l config.Leak) *Engine {
		return ownRig(t, both(config.BlockAlways), config.Policy{ID: 1, Name: "p", Enabled: true, Action: direct, Domains: []string{rule}, Leak: l}, all(2, allow))
	}
	at := Flow{App: browser, Names: []string{doh}, Dst: netip.MustParseAddr("8.8.8.8"), Network: "tcp", Port: 853}
	if v := site(doh, block).Decide(at); v.Action != refuse {
		t.Errorf("own block of its site: %+v", v)
	}
	if v, no := site("drop:"+canary, config.Leak{DoHCanary: yes}).NoSuchName(Flow{App: browser, Names: []string{canary}, Lookup: true}); !no || v.PolicyName != "p" {
		t.Errorf("dropped name: %+v %v", v, no)
	}
	// Refused by the device: its word is on the record, whatever else the
	// policy refuses. By the policy's own choice: the policy's.
	quic := Flow{App: browser, Dst: netip.MustParseAddr("8.8.8.8"), Network: "udp", Port: 443}
	if v := ownRig(t, both(config.BlockAlways), app(1, tun, config.Leak{BlockQUIC: yes})).Decide(quic); v.Rule != "dns:doh" || v.PolicyName != allApps {
		t.Errorf("record: %+v", v)
	}
	if v := ownRig(t, both(config.BlockAlways), app(1, direct, block)).Decide(quic); v.Rule != "leak:doh" || v.PolicyName != "app" {
		t.Errorf("record of an own block: %+v", v)
	}
	// Past its own allowance the policy's other blocks are on the record.
	open := allow
	open.BlockQUIC = yes
	if v := ownRig(t, both(config.BlockAlways), app(1, tun, open)).Decide(quic); v.Rule != "leak:quic" || v.PolicyName != "app" {
		t.Errorf("record past an allowance: %+v", v)
	}
	// Each mode by itself.
	e := ownRig(t, func(c *config.Config) { c.BlockDoT, c.BlockDoH = config.BlockAlways, config.BlockNever }, app(1, tun, config.Leak{BlockDoH: yes, OwnDoH: true}))
	for port, want := range map[uint16]string{853: "dns:dot", 443: "leak:doh"} {
		if v := e.Decide(Flow{App: browser, Dst: netip.MustParseAddr("8.8.8.8"), Network: "tcp", Port: port}); v.Rule != want {
			t.Errorf("port %d: %+v, want %s", port, v, want)
		}
	}
}

const refuse = config.ActionBlock

// held is how many sessions this device has.
func held(s *Sessions) int {
	_, n := s.Size("")
	return n
}

// What if: and drop[...]: rules remember when the device refuses DoT.
func TestEncryptedDNSRemembers(t *testing.T) {
	allow := config.Leak{BlockDoT: config.Ptr(false), OwnDoT: true}
	mk := func(l config.Leak, sites ...string) (*Engine, *Sessions, Flow) {
		s := NewSessions()
		e := ownRig(t, func(c *config.Config) { c.BlockDoT = config.BlockAlways },
			config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: sites, Leak: l})
		return e, s, Flow{Names: []string{"x.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Network: "tcp", Port: 853, Sessions: s, Opening: true}
	}
	e, s, f := mk(config.Leak{}, "route:x.example")
	if v := e.Decide(f); v.Rule != "dns:dot" || held(s) != 0 {
		t.Errorf("refused: %+v, remembered %v", v, held(s))
	}
	e, s, f = mk(allow, "route:x.example")
	if v := e.Decide(f); v.Action != tun || held(s) == 0 {
		t.Errorf("allowed: %+v, remembered %v", v, held(s))
	}
	// The policy lets DoT through but drops the site: that is remembered
	// for the address, as without a device-wide setting.
	c := func(apps ...string) (*Engine, *Sessions, Flow) {
		s := NewSessions()
		e := ownRig(t, func(c *config.Config) { c.BlockDoT = config.BlockAlways },
			config.Policy{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Apps: apps, Domains: []string{"drop[ttl=1h]:x.example"}, Leak: allow})
		return e, s, Flow{App: config.App{Path: "/Browser"}, Names: []string{"x.example"}, Dst: netip.MustParseAddr("192.0.2.1"), Network: "tcp", Port: 853, Sessions: s, Opening: true}
	}
	for _, apps := range [][]string{{"name:Browser"}, nil} {
		e, s, f = c(apps...)
		if v := e.Decide(f); v.Action != refuse || held(s) == 0 {
			t.Errorf("dropped, apps %v: %+v, remembered %v", apps, v, held(s))
		}
	}
	// The condition ends between the two looks Decide takes: refused, not
	// sent out directly.
	e, s, f = mk(allow, "if:a.example;then:route:x.example")
	open := s.Opened("", []string{"a.example"}, netip.MustParseAddr("192.0.2.9"))
	e.between = func() { open.Close() }
	if v := e.Decide(f); v.Rule != "dns:dot" {
		t.Errorf("no longer allowed: %+v", v)
	}
}

// At a saved router whose policy carries all traffic, the router's own
// networks are reached through it directly, not by a later policy.
func TestAllTrafficAtRouter(t *testing.T) {
	c := config.Default()
	c.Mode = config.ModeConnected
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Routers = []config.Router{{Key: "H", Name: "Home"}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"t"}, AllTraffic: true, KillSwitch: config.Ptr(true),
			AtRouters: map[string]config.Place{"H": {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo"}}},
		{ID: 2, Name: "later", Enabled: true, Action: config.ActionBlock, AllTraffic: true},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	other, pub := netip.MustParseAddr("192.168.2.9"), netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		at   string
		dst  netip.Addr
		want string
	}{{"H", other, config.ActionDirect}, {"H", pub, config.ActionRouter}, {"", other, config.ActionTunnel}} {
		if v := e.Decide(Flow{At: tc.at, Dst: tc.dst, Network: "tcp", Port: 80}); v.Action != tc.want || v.Policy != 1 {
			t.Errorf("at %q, %s: %+v, want %s", tc.at, tc.dst, v, tc.want)
		}
	}
}
