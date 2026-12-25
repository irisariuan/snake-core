package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestAppSites(t *testing.T) {
	safari := config.App{Path: "/Applications/Safari.app/Contents/MacOS/Safari"}
	chrome := config.App{Path: "/Applications/Chrome.app/Contents/MacOS/Chrome"}
	slack := config.App{Path: "/Applications/Slack.app/Contents/MacOS/Slack"}
	curl := config.App{Path: "/usr/bin/curl"}
	const limited = "[route=false,tag=web]:/Applications/Safari.app"
	name := func(a config.App, n string) Flow { return Flow{App: a, Names: []string{n}, Network: "tcp", Port: 443} }
	addr := func(a config.App, ip string) Flow {
		return Flow{App: a, Dst: netip.MustParseAddr(ip), Network: "tcp", Port: 443}
	}
	type check struct {
		what string
		f    Flow
		rule string // "" for not matched
	}
	for _, tc := range []struct {
		name   string
		p      config.Policy
		checks []check
	}{
		{"only the sites of a named app", config.Policy{
			Apps:    []string{limited, "[tag=web;route=false]:/Applications/Chrome.app"},
			Domains: []string{"app[tag=web]:youtube.com", "app[tag=web]:192.0.2.0/24", "app[tag=web]:!help.youtube.com", "app[tag=web]:drop:ads.youtube.com"},
		}, []check{
			{"site", name(safari, "www.youtube.com"), "app[tag=web]:youtube.com"},
			{"the group", name(chrome, "youtube.com"), "app[tag=web]:youtube.com"},
			{"address", addr(safari, "192.0.2.9"), "app[tag=web]:cidr:192.0.2.0/24"},
			{"exclusion", name(safari, "help.youtube.com"), ""},
			{"drop", name(safari, "ads.youtube.com"), "app[tag=web]:drop:ads.youtube.com"},
			{"the rest of the app", name(safari, "example.com"), ""},
			{"another app", name(curl, "youtube.com"), ""},
			{"another app, address", addr(curl, "192.0.2.9"), ""},
		}},
		{"other apps stay whole", config.Policy{
			Apps:    []string{limited, "/Applications/Slack.app"},
			Domains: []string{"app[tag=web]:youtube.com"},
		}, []check{
			{"whole", name(slack, "example.com"), "app"},
			{"named", name(safari, "youtube.com"), "app[tag=web]:youtube.com"},
			{"named, other site", name(safari, "example.com"), ""},
			{"neither", name(curl, "youtube.com"), ""},
		}},
		{"a tag alone changes nothing", config.Policy{
			Apps:    []string{"[tag=web]:/Applications/Safari.app"},
			Domains: []string{"app[tag=web]:!example.com"},
		}, []check{
			{"whole", name(safari, "youtube.com"), "app"},
			{"but one site", name(safari, "example.com"), ""},
			{"another app", name(curl, "youtube.com"), ""},
		}},
		{"plain sites are for every app when none is taken", config.Policy{
			Apps:    []string{limited},
			Domains: []string{"app[tag=web]:youtube.com", "example.com"},
		}, []check{
			{"plain", name(curl, "example.com"), "example.com"},
			{"plain, the named app too", name(safari, "example.com"), "example.com"},
			{"scoped", name(curl, "youtube.com"), ""},
		}},
		{"plain sites are for the taken apps", config.Policy{
			Apps:    []string{limited, "/Applications/Slack.app"},
			Domains: []string{"app[tag=web]:youtube.com", "example.com", "!no.example.com"},
		}, []check{
			{"plain", name(slack, "example.com"), "example.com"},
			{"plain, only its sites", name(slack, "youtube.com"), ""},
			{"plain, not the named app", name(safari, "example.com"), ""},
		}},
		{"an app in brackets", config.Policy{
			Domains: []string{"app:(name:curl):example.com"},
		}, []check{
			{"match", name(curl, "example.com"), "app:(name:curl):example.com"},
			{"other site", name(curl, "example.org"), ""},
			{"other app", name(slack, "example.com"), ""},
		}},
		{"a left out app stays out", config.Policy{
			Apps: []string{limited}, ExcludeApps: []string{"name:Safari"},
			Domains: []string{"app[tag=web]:youtube.com"},
		}, []check{{"site", name(safari, "youtube.com"), ""}}},
		{"all traffic of the taken apps", config.Policy{
			AllTraffic: true, Apps: []string{limited, "/Applications/Slack.app"},
			Domains: []string{"app[tag=web]:youtube.com"},
		}, []check{
			{"taken", name(slack, "a.example"), "all"},
			{"named", name(safari, "a.example"), ""},
			{"named, its site", name(safari, "youtube.com"), ""}, // site rules are not used
		}},
		{"comments and exclusions bring in no other app", config.Policy{
			Apps:    []string{limited},
			Domains: []string{"# note", "", "app[tag=web]:youtube.com", "!help.youtube.com"},
		}, []check{
			{"site", name(safari, "youtube.com"), "app[tag=web]:youtube.com"},
			{"exclusion", name(safari, "help.youtube.com"), ""},
			{"another app's QUIC", Flow{App: curl, Dst: netip.MustParseAddr("192.0.2.1"), Network: "udp", Port: 443}, ""},
		}},
		{"only named", config.Policy{Apps: []string{limited}}, []check{
			{"itself", name(safari, "a.example"), ""}, {"another", name(curl, "a.example"), ""},
		}},
	} {
		p := tc.p
		p.ID, p.Name, p.Enabled, p.Tunnels = 1, "p", true, []string{"t"}
		// Protection covers the apps the policy has rules for, and no others.
		p.Leak = config.Leak{BlockQUIC: config.Ptr(true)}
		c := config.Default()
		c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
		c.Policies = []config.Policy{p}
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		e := New(c, nil)
		if len(e.Unsupported) > 0 {
			t.Errorf("%s: %v", tc.name, e.Unsupported)
		}
		for _, k := range tc.checks {
			if v := e.Decide(k.f); v.Rule != k.rule || v.Matched != (k.rule != "") {
				t.Errorf("%s, %s: got %q (%s), want %q", tc.name, k.what, v.Rule, v.Action, k.rule)
			}
		}
	}
}

func TestAppSiteLeaks(t *testing.T) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.RuleLists = []config.RuleList{{Name: "l", Domains: []string{"app[tag=gone]:example.com"}}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Lists: []string{"l"},
		Domains: []string{"app:(name:curl):example.com"}, Leak: config.Leak{BlockQUIC: config.Ptr(true)}}}
	c.Policies[0].Domains = append(c.Policies[0].Domains, "app:(name:curl):asn:64500")
	e := New(c, nil)
	quic := func(path string) string {
		return e.Decide(Flow{App: config.App{Path: path}, Dst: netip.MustParseAddr("192.0.2.1"), Network: "udp", Port: 443}).Rule
	}
	if got := quic("/usr/bin/curl"); got != "leak:quic" {
		t.Errorf("the app with sites: %q", got)
	}
	if got := quic("/usr/bin/ssh"); got != "" {
		t.Errorf("an app the policy has nothing for: %q", got)
	}
	if len(e.Unsupported) != 2 {
		t.Errorf("an unknown tag and a network number are reported: %v", e.Unsupported)
	}
}
