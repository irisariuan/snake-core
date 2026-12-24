package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func cfg() *config.Config {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}, {ID: "nyc", Type: config.TypeWireGuard, Enabled: true}}
	c.RuleLists = []config.RuleList{{Name: "video", Domains: []string{"**.nflxvideo.net"}, CIDRs: []string{"203.0.113.0/24"}}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "steam direct", Enabled: true, Action: config.ActionDirect, Apps: []string{"name:steam*"}},
		{ID: 2, Name: "safari tokyo", Enabled: true, Tunnels: []string{"tokyo"}, Apps: []string{"/Applications/Safari.app"}, KillSwitch: config.Ptr(true)},
		{ID: 3, Name: "netflix from chrome", Enabled: true, Tunnels: []string{"nyc", "tokyo"},
			Apps:    []string{"id:com.google.Chrome"},
			Domains: []string{"netflix.com", "!=help.netflix.com", "drop:ads.netflix.com", "drop:cidr:198.51.100.7"}, Lists: []string{"video"}},
		{ID: 4, Name: "everyone", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"example.org", "netflix.com"}, ASNs: []int{64500}, ExcludeApps: []string{"curl"}},
		{ID: 5, Name: "off", Enabled: false, Tunnels: []string{"tokyo"}, Domains: []string{"disabled.test"}},
		{ID: 6, Name: "blocker", Enabled: true, Action: config.ActionBlock, Domains: []string{"~tracker"}},
	}
	return c
}

func TestDecide(t *testing.T) {
	c := cfg()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, func(n int) *Prefixes {
		if n == 64500 {
			return NewPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
		}
		return nil
	})
	safari := config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}
	chrome := config.App{Path: "/Applications/Google Chrome.app/Contents/Frameworks/x/Google Chrome Helper", ID: "com.google.Chrome"}
	steam := config.App{Path: "/Users/a/Library/Steam/steam_osx"}
	curl := config.App{Path: "/usr/bin/curl"}
	other := config.App{Path: "/usr/bin/ssh"}
	ip := netip.MustParseAddr
	tests := []struct {
		name   string
		f      Flow
		action string
		policy int
		rule   string
	}{
		{"whole app direct", Flow{App: steam, Names: []string{"netflix.com"}}, config.ActionDirect, 1, "app"},
		{"whole app tunnel", Flow{App: safari, Dst: ip("8.8.8.8")}, config.ActionTunnel, 2, "app"},
		{"app + domain", Flow{App: chrome, Names: []string{"www.netflix.com"}}, config.ActionTunnel, 3, "netflix.com"},
		{"app + list domain via cname", Flow{App: chrome, Names: []string{"play.partner.tv", "x1.oca.nflxvideo.net"}}, config.ActionTunnel, 3, "**.nflxvideo.net"},
		{"app + list cidr", Flow{App: chrome, Dst: ip("203.0.113.9")}, config.ActionTunnel, 3, "cidr:203.0.113.0/24"},
		{"drop wins over include", Flow{App: chrome, Names: []string{"ads.netflix.com"}}, config.ActionBlock, 3, "drop:ads.netflix.com"},
		{"drop cidr", Flow{App: chrome, Dst: ip("198.51.100.7")}, config.ActionBlock, 3, "drop:cidr:198.51.100.7/32"},
		{"exclusion falls to later policy", Flow{App: chrome, Names: []string{"help.netflix.com"}}, config.ActionTunnel, 4, "netflix.com"},
		{"app with destinations does not take the whole app", Flow{App: chrome, Names: []string{"example.com"}}, config.ActionDirect, 0, ""},
		{"destination only, any app", Flow{App: other, Names: []string{"a.example.org"}}, config.ActionTunnel, 4, "example.org"},
		{"unknown app still gets destination policies", Flow{Names: []string{"example.org"}}, config.ActionTunnel, 4, "example.org"},
		{"asn v4", Flow{App: other, Dst: ip("192.0.2.55")}, config.ActionTunnel, 4, "asn:64500"},
		{"asn v6", Flow{App: other, Dst: ip("2001:db8::1")}, config.ActionTunnel, 4, "asn:64500"},
		{"asn v4-mapped", Flow{App: other, Dst: ip("::ffff:192.0.2.55")}, config.ActionTunnel, 4, "asn:64500"},
		{"excluded app", Flow{App: curl, Names: []string{"example.org"}}, config.ActionDirect, 0, ""},
		{"disabled policy", Flow{App: other, Names: []string{"disabled.test"}}, config.ActionDirect, 0, ""},
		{"block policy", Flow{App: other, Names: []string{"cdn.tracker-x.net"}}, config.ActionBlock, 6, "~tracker"},
		{"nothing", Flow{App: other, Dst: ip("9.9.9.9")}, config.ActionDirect, 0, ""},
	}
	for _, tc := range tests {
		v := e.Decide(tc.f)
		if v.Action != tc.action || v.Policy != tc.policy || v.Rule != tc.rule || v.Matched != (tc.policy != 0) {
			t.Errorf("%s: got %+v, want action %s policy %d rule %q", tc.name, v, tc.action, tc.policy, tc.rule)
		}
	}
	v := e.Decide(Flow{App: chrome, Names: []string{"netflix.com"}})
	if len(v.Tunnels) != 2 || v.Tunnels[0] != "nyc" {
		t.Errorf("tunnels: %v", v.Tunnels)
	}
	if v := e.Decide(Flow{App: safari}); !v.KillSwitch {
		t.Error("kill switch not carried")
	}
}

func TestAppRules(t *testing.T) {
	tests := []struct {
		rule string
		app  config.App
		want bool
	}{
		{"/Applications/Safari.app", config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, true},
		{"/Applications/Safari.app/", config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, true},
		{"/Applications/Safari.app", config.App{Path: "/Applications/Safari.app2/x"}, false},
		{"/Applications/Safari.app", config.App{Path: "/applications/safari.app/x"}, false},
		{"/usr/bin/curl", config.App{Path: "/usr/bin/curl"}, true},
		{"/Applications/*.app", config.App{Path: "/Applications/Mail.app/Contents/MacOS/Mail"}, true},
		{"/Applications/*.app", config.App{Path: "/Users/a/Applications/Mail.app/Contents/MacOS/Mail"}, false},
		{`C:\Program Files\Steam`, config.App{Path: `c:\program files\steam\steam.exe`, Fold: true}, true},
		{`C:\Program Files\Steam`, config.App{Path: `c:\program files\steam\steam.exe`}, false},
		{"curl", config.App{Path: "/opt/homebrew/bin/curl"}, true},
		{"name:CURL", config.App{Path: "/opt/homebrew/bin/curl"}, true},
		{"name:Google Chrome*", config.App{Path: "/x/Google Chrome Helper"}, true},
		{"curl", config.App{Path: "/opt/homebrew/bin/curl2"}, false},
		{"id:com.apple.safari", config.App{ID: "com.apple.Safari"}, true},
		{"id:com.apple.*", config.App{ID: "com.apple.Safari"}, true},
		{"id:com.apple.Safari", config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, false},
		{"curl", config.App{}, false},
	}
	for _, tc := range tests {
		r, err := config.ParseApp(tc.rule)
		if err != nil {
			t.Errorf("%s: %v", tc.rule, err)
			continue
		}
		if got := r.Match(tc.app); got != tc.want {
			t.Errorf("%s on %+v: got %v", tc.rule, tc.app, got)
		}
	}
	for _, bad := range []string{"", "  ", "/", "name:", "name:a/b", "id:", "name:[a"} {
		if _, err := config.ParseApp(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := []func(*config.Config){
		func(c *config.Config) { c.Mode = "x" },
		func(c *config.Config) { c.Policies[1].Tunnels = []string{"nope"} },
		func(c *config.Config) { c.Policies[1].Tunnels = nil },
		func(c *config.Config) { c.Policies[2].Lists = []string{"nope"} },
		func(c *config.Config) { c.Policies[2].Domains = []string{"com"} },
		func(c *config.Config) { c.Policies[2].CIDRs = []string{"300.1.1.1"} },
		func(c *config.Config) { c.Policies[2].Apps = []string{"name:a/b"} },
		func(c *config.Config) { c.Policies[2].ID = 1 },
		func(c *config.Config) { c.Tunnels[1].ID = "tokyo" },
		func(c *config.Config) { c.Tunnels[1].Type = "ipsec" },
		func(c *config.Config) { c.Policies[0].Action = "maybe" },
	}
	for i, f := range bad {
		c := cfg()
		f(c)
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: accepted", i)
		}
	}
	// Connected mode: a policy may name a policy of the router and have
	// no tunnel of the device (then it only works at home).
	c := cfg()
	c.Mode = config.ModeConnected
	c.Policies[1].Tunnels = nil
	c.Policies[1].RouterPolicy = "Tokyo apps"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	// A tunnel the device no longer has is dropped (it was deleted).
	c.Policies[1].Tunnels = []string{"wgx3"}
	if err := c.Validate(); err != nil || len(c.Policies[1].Tunnels) != 0 {
		t.Errorf("deleted tunnel: %v, tunnels %v", err, c.Policies[1].Tunnels)
	}
	c = cfg()
	c.Policies[1].Tunnels = nil
	c.Policies[1].RouterPolicy = "Tokyo apps"
	if err := c.Validate(); err == nil {
		t.Error("isolated mode accepted a policy without a tunnel")
	}
}

// Profiles: one runs at a time; a policy shared by two profiles works in
// both; a router linked to a profile switches to it; a pick by hand wins.
func TestProfiles(t *testing.T) {
	c := cfg()
	c.Routers = []config.Router{{Key: "home-key", Name: "Home"}, {Key: "office-key", Name: "Office"}}
	c.Profiles = []config.Profile{
		{ID: 1, Name: "Away", Policies: []int{2, 4, 99}},
		{ID: 2, Name: "Home", Routers: []string{"home-key", "gone-key"}, Policies: []int{1, 2}},
	}
	c.DefaultProfile = 1
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Profiles[0].Policies; len(got) != 2 {
		t.Fatalf("removed policy kept: %v", got)
	}
	if got := c.Profiles[1].Routers; len(got) != 1 {
		t.Fatalf("forgotten router kept: %v", got)
	}
	safari := config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}
	steam := config.App{Path: "/Users/a/Library/Steam/steam_osx"}
	other := config.App{Path: "/usr/bin/true"}
	org := []string{"example.org"}
	check := func(c *config.Config, at string, app config.App, names []string, want string) {
		t.Helper()
		v := New(c, nil).Decide(Flow{App: app, Names: names, At: at})
		if v.PolicyName != want {
			t.Errorf("at %q, %s %v: policy %q, want %q", at, app.Path, names, v.PolicyName, want)
		}
	}
	// Away: default profile "Away" (policies 2 and 4).
	check(c, "", steam, nil, "")
	check(c, "", other, org, "everyone")
	check(c, "", safari, nil, "safari tokyo")
	// Office is linked to no profile: the default runs.
	check(c, "office-key", other, org, "everyone")
	// Home router: profile "Home" (1 and 2); policy 2 is shared.
	check(c, "home-key", steam, nil, "steam direct")
	check(c, "home-key", other, org, "")
	check(c, "home-key", safari, nil, "safari tokyo")
	if p, why := c.ProfileAt("home-key"); p == nil || p.Name != "Home" || why != config.ProfileByRouter {
		t.Fatalf("ProfileAt(home) = %v, %q", p, why)
	}
	// Picked by hand: "Away" even at home.
	c.ProfilePick = 1
	check(c, "home-key", other, org, "everyone")
	// No default and no pick: every policy runs away.
	c.ProfilePick, c.DefaultProfile = 0, 0
	check(c, "", steam, nil, "steam direct")

	// A router linked to two profiles is refused.
	bad := cfg()
	bad.Routers = c.Routers
	bad.Profiles = []config.Profile{{ID: 1, Name: "A", Routers: []string{"home-key"}}, {ID: 2, Name: "B", Routers: []string{"home-key"}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("a router linked to two profiles was accepted")
	}
	bad.Profiles = []config.Profile{{ID: 1, Name: "A"}, {ID: 1, Name: "B"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("two profiles with one id were accepted")
	}
}

// A policy's switch belongs to the running profile: a policy switched
// off on its own runs in a profile that has it on, and a folder that is
// off turns it off in every profile. An older app's config (no
// profile_switches) keeps what ran: switched-off policies leave every
// profile.
func TestProfileSwitches(t *testing.T) {
	disabled := config.App{Path: "/usr/bin/true"}
	check := func(c *config.Config, want string) {
		t.Helper()
		v := New(c, nil).Decide(Flow{App: disabled, Names: []string{"disabled.test"}})
		if v.PolicyName != want {
			t.Errorf("policy %q, want %q", v.PolicyName, want)
		}
	}
	// Policy 5 ("off") is switched off on its own.
	c := cfg()
	c.Profiles = []config.Profile{{ID: 1, Name: "Away", Policies: []int{5}}}
	c.DefaultProfile = 1
	c.ProfileSwitches = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	check(c, "off")
	if !c.MayRun(c.Policies[4]) {
		t.Error("MayRun: policy on in a profile")
	}
	// No profile runs: its own switch counts.
	c.DefaultProfile = 0
	check(c, "")
	// A folder that is off wins over the profile.
	c.DefaultProfile = 1
	c.Folders = []config.Folder{{Name: "F", Off: true}}
	c.Policies[4].Folder = "F"
	check(c, "")
	if c.MayRun(c.Policies[4]) {
		t.Error("MayRun: policy in a folder that is off")
	}

	// An older app's config: policy 5 was off, so it leaves the profile.
	old := cfg()
	old.Profiles = []config.Profile{{ID: 1, Name: "Away", Policies: []int{4, 5}}}
	old.DefaultProfile = 1
	if err := old.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := old.Profiles[0].Policies; len(got) != 1 || got[0] != 4 || !old.ProfileSwitches {
		t.Fatalf("after migration: %v, switches %v", got, old.ProfileSwitches)
	}
	// Validating again keeps it (a new app's own switch off no longer drops it).
	old.Profiles[0].Policies = []int{4, 5}
	if err := old.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := old.Profiles[0].Policies; len(got) != 2 {
		t.Fatalf("second validate dropped: %v", got)
	}
}

// A router's policy for all traffic blocks by its rules; the networks the
// device is on stay out of the rest.
func TestAllTrafficRules(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "a", Type: config.TypeWireGuard}}
	c.Policies = []config.Policy{{ID: 1, Name: "Rest", Enabled: true, Tunnels: []string{"a"}, AllTraffic: true, AllTrafficRules: true, Domains: []string{"drop:ads.example"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	for _, x := range []struct {
		dst, name, want string
		near            bool
	}{
		{"192.0.2.1", "ads.example", config.ActionBlock, false},
		{"192.0.2.1", "", config.ActionTunnel, false},
		{"2001:db8::1", "", config.ActionTunnel, false},
		{"192.168.1.5", "", config.ActionTunnel, false},
		{"192.168.1.5", "", config.ActionDirect, true},
		{"224.0.0.251", "", config.ActionDirect, false},
		{"fe80::1", "", config.ActionDirect, false},
	} {
		f := Flow{Network: "tcp", Dst: netip.MustParseAddr(x.dst), Port: 443, Near: x.near}
		if x.name != "" {
			f.Names = []string{x.name}
		}
		if v := e.Decide(f); v.Action != x.want {
			t.Errorf("%s %s: %s, want %s", x.dst, x.name, v.Action, x.want)
		}
	}
}
