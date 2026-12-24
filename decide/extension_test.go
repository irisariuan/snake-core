package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

func extensionEngine(t *testing.T, pols ...config.Policy) *Engine {
	t.Helper()
	c := config.Default()
	for _, id := range []string{"a", "b", "k"} {
		c.Tunnels = append(c.Tunnels, config.Tunnel{ID: id, Name: id, Type: config.TypeWireGuard, Enabled: true})
	}
	for i := range pols {
		pols[i].ID, pols[i].Enabled = i+1, true
		if pols[i].Name == "" {
			pols[i].Name = string(rune('A' + i))
		}
	}
	c.Policies = pols
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return New(c, nil)
}

// told decides f as the engine does, with these answers: one that is not there
// fails. It returns who was asked.
func told(e *Engine, f Flow, answers map[string]ruleset.Says) (Verdict, []string) {
	f.Extensions = &ruleset.Said{}
	var asked []string
	for n := e.Asks(f); n != ""; n = e.Asks(f) {
		a, ok := answers[n]
		a.Failed = !ok
		asked = append(asked, n)
		f.Extensions.Set(n, a)
	}
	return e.Decide(f), asked
}

func TestExtensions(t *testing.T) {
	on := true
	tunnel := func(id string, rules ...string) config.Policy {
		return config.Policy{Tunnels: []string{id}, Domains: rules}
	}
	guarded := func(rules ...string) config.Policy {
		p := tunnel("k", rules...)
		p.KillSwitch = &on
		return p
	}
	does := func(action string, rules ...string) config.Policy {
		return config.Policy{Action: action, Domains: rules}
	}
	yes, no, block := ruleset.Says{Yes: true}, ruleset.Says{}, ruleset.Says{Block: true}
	type says = map[string]ruleset.Says
	const site = "site.example"
	for _, tc := range []struct {
		name   string
		pols   []config.Policy
		say    says
		lookup bool
		policy int
		action string
		failed bool // Unanswered is set
		asked  int
	}{
		{"yes", []config.Policy{tunnel("a", "extension:x")}, says{"x": yes}, false, 1, config.ActionTunnel, false, 1},
		{"no", []config.Policy{tunnel("a", "extension:x")}, says{"x": no}, false, 0, config.ActionDirect, false, 1},
		{"block", []config.Policy{tunnel("a", "extension:x")}, says{"x": block}, false, 1, config.ActionBlock, false, 1},
		{"block wins over the policy's own site", []config.Policy{tunnel("a", site, "extension:x")}, says{"x": block}, false, 1, config.ActionBlock, false, 1},
		{"an exclusion is not asked about", []config.Policy{tunnel("a", "!"+site, "extension:x")}, says{"x": yes}, false, 0, config.ActionDirect, false, 0},
		{"nor what is dropped", []config.Policy{tunnel("a", "drop:"+site, "extension:x")}, says{"x": yes}, false, 1, config.ActionBlock, false, 0},
		{"nor what an earlier policy takes", []config.Policy{tunnel("b", site), tunnel("a", "extension:x")}, says{"x": block}, false, 1, config.ActionTunnel, false, 0},
		{"a word", []config.Policy{tunnel("a", "extension:x;is:work"), tunnel("b", "extension:x;is:games")}, says{"x": {Word: "Games"}}, false, 2, config.ActionTunnel, false, 1},
		{"a word is no yes", []config.Policy{tunnel("a", "extension:x")}, says{"x": {Word: "work"}}, false, 0, config.ActionDirect, false, 1},
		{"a yes is no word", []config.Policy{tunnel("a", "extension:x;is:work")}, says{"x": yes}, false, 0, config.ActionDirect, false, 1},
		{"one name in two cases", []config.Policy{tunnel("a", "extension:X;is:work"), tunnel("b", "extension:x;is:games")}, says{"X": {Word: "games"}}, false, 2, config.ActionTunnel, false, 1},
		{"a policy that blocks", []config.Policy{does(config.ActionBlock, "extension:x")}, says{"x": yes}, false, 1, config.ActionBlock, false, 1},

		// The failure table.
		{"tunnel or direct", []config.Policy{tunnel("a", "extension:x")}, nil, false, 1, config.ActionTunnel, true, 1},
		{"direct or tunnel", []config.Policy{does(config.ActionDirect, "extension:x"), tunnel("a", site)}, nil, false, 2, config.ActionTunnel, true, 1},
		{"direct or tunnel, by two that failed", []config.Policy{does(config.ActionDirect, "extension:x"), tunnel("a", "extension:y")}, nil, false, 2, config.ActionTunnel, true, 2},
		{"two tunnels", []config.Policy{tunnel("a", "extension:x"), tunnel("b", site)}, nil, false, 1, config.ActionTunnel, true, 1},
		{"two tunnels, the second with a kill switch", []config.Policy{tunnel("a", "extension:x"), guarded(site)}, nil, false, 2, config.ActionTunnel, true, 1},
		{"two tunnels, the first with a kill switch", []config.Policy{guarded("extension:x"), tunnel("b", site)}, nil, false, 1, config.ActionTunnel, true, 1},
		{"three", []config.Policy{does(config.ActionDirect, "extension:x"), tunnel("a", "extension:x;is:w"), guarded("extension:y"), tunnel("b", site)}, nil, false, 3, config.ActionTunnel, true, 2},
		{"a block is skipped", []config.Policy{does(config.ActionBlock, "extension:x")}, nil, false, 0, config.ActionDirect, false, 1},
		{"a later rule still blocks", []config.Policy{tunnel("a", "extension:x"), does(config.ActionBlock, site)}, nil, false, 2, config.ActionBlock, true, 1},
		{"onfail=block", []config.Policy{tunnel("a", "extension[onfail=block]:x")}, nil, false, 1, config.ActionBlock, false, 1},
		{"onfail=block, but it said no", []config.Policy{tunnel("a", "extension[onfail=block]:x")}, says{"x": no}, false, 0, config.ActionDirect, false, 1},
		{"the policy takes the site itself", []config.Policy{tunnel("a", "extension:x", site), guarded(site)}, nil, false, 1, config.ActionTunnel, false, 1},
		{"direct either way", []config.Policy{does(config.ActionDirect, "extension:x")}, nil, false, 0, config.ActionDirect, true, 1},

		// Lookups go where the connection would.
		{"lookup, yes", []config.Policy{tunnel("a", "extension:x")}, says{"x": yes}, true, 1, config.ActionTunnel, false, 1},
		{"lookup, failed", []config.Policy{does(config.ActionDirect, "extension:x"), tunnel("a", site)}, nil, true, 2, config.ActionTunnel, true, 1},
		{"lookup of what is blocked goes on to the tunnel", []config.Policy{tunnel("a", "extension:x"), tunnel("b", site)}, says{"x": block}, true, 2, config.ActionTunnel, false, 1},
		{"lookup, tunnel or blocked", []config.Policy{tunnel("a", "extension:x"), does(config.ActionBlock, site)}, nil, true, 1, config.ActionTunnel, true, 1},
		{"lookup, blocked before and failed", []config.Policy{does(config.ActionBlock, site), tunnel("a", "extension:x")}, nil, true, 2, config.ActionTunnel, true, 1},
		{"lookup, direct or by none", []config.Policy{does(config.ActionDirect, "extension:x")}, nil, true, 0, config.ActionDirect, true, 1},
		{"lookup, direct or blocked", []config.Policy{does(config.ActionDirect, "extension:x"), does(config.ActionBlock, site)}, nil, true, 2, config.ActionBlock, true, 1},
		{"lookup, onfail=block, one policy", []config.Policy{guarded("extension[onfail=block]:x")}, nil, true, 1, config.ActionTunnel, true, 1},
		{"lookup, onfail=block", []config.Policy{tunnel("a", "extension[onfail=block]:x"), guarded(site)}, nil, true, 2, config.ActionTunnel, true, 1},
	} {
		e := extensionEngine(t, tc.pols...)
		for _, opening := range []bool{false, true} {
			f := Flow{Names: []string{site}, Lookup: tc.lookup, Opening: opening && !tc.lookup, Sessions: NewSessions()}
			if !tc.lookup {
				f.Dst, f.Network, f.Port = netip.MustParseAddr("203.0.113.7"), "tcp", 443
			}
			v, asked := told(e, f, tc.say)
			if v.Policy != tc.policy || v.Action != tc.action || v.Unanswered != "" != tc.failed || len(asked) != tc.asked {
				t.Errorf("%s: %+v, asked %v", tc.name, v, asked)
			}
		}
	}
}

// Without anyone to ask, all of them have failed, and nothing breaks.
func TestExtensionsNotAsked(t *testing.T) {
	e := extensionEngine(t, config.Policy{Tunnels: []string{"a"}, Domains: []string{"extension:x"}})
	f := Flow{Names: []string{"site.example"}, Dst: netip.MustParseAddr("203.0.113.7"), Network: "tcp", Port: 443}
	if v := e.Decide(f); v.Action != config.ActionTunnel || v.Unanswered != "extension:x" {
		t.Errorf("%+v", v)
	}
	if e := extensionEngine(t, config.Policy{Tunnels: []string{"a"}, Domains: []string{"a.example"}}); e.UsesExtensions() || e.Asks(f) != "" {
		t.Error("asks without a rule")
	}
}

// What a session: or if: rule remembers belongs to the way that is taken.
func TestExtensionFailedRemembersNothing(t *testing.T) {
	on := true
	e := extensionEngine(t,
		config.Policy{Tunnels: []string{"k"}, KillSwitch: &on, Domains: []string{"extension:x"}},
		config.Policy{Tunnels: []string{"a"}, Domains: []string{"route[ttl=1h]:site.example"}})
	s := NewSessions()
	f := Flow{Names: []string{"site.example"}, Dst: netip.MustParseAddr("203.0.113.7"), Network: "tcp", Port: 443, Sessions: s, Opening: true}
	if v, _ := told(e, f, nil); v.Policy != 1 {
		t.Fatalf("%+v", v)
	}
	if _, got := s.Size(""); got > 0 {
		t.Errorf("remembered: %d", got)
	}
	if v, _ := told(e, f, map[string]ruleset.Says{"x": {}}); v.Policy != 2 {
		t.Fatalf("%+v", v)
	}
}

// A call that goes on is not judged by an extension again.
func TestExtensionNoSteps(t *testing.T) {
	e := extensionEngine(t, config.Policy{Tunnels: []string{"a"}, Domains: []string{"extension:x"}})
	f := Flow{Names: []string{"site.example"}, Dst: netip.MustParseAddr("203.0.113.7"), Network: "udp", Port: 443, NoSteps: true}
	if v, asked := told(e, f, map[string]ruleset.Says{"x": {Yes: true}}); v.Matched || len(asked) > 0 {
		t.Errorf("%+v, asked %v", v, asked)
	}
}

// Something a rule goes by ends between the two looks: the way is compared
// again.
func TestExtensionFailedComparesAgain(t *testing.T) {
	on := true
	e := extensionEngine(t,
		config.Policy{Tunnels: []string{"a"}, Domains: []string{"extension:x"}},
		config.Policy{Tunnels: []string{"k"}, KillSwitch: &on, Domains: []string{"if:open.example;then:route:site.example"}})
	s := NewSessions()
	dst := netip.MustParseAddr("203.0.113.7")
	open := s.Opened("", []string{"open.example"}, netip.MustParseAddr("203.0.113.8"))
	f := Flow{Names: []string{"site.example"}, Dst: dst, Network: "tcp", Port: 443, Sessions: s, Opening: true}
	ask := f
	ask.Opening = false
	if v, _ := told(e, ask, nil); v.Policy != 2 {
		t.Fatalf("%+v", v)
	}
	e.between = open.Close
	if v, _ := told(e, f, nil); v.Policy != 1 || v.Action != config.ActionTunnel {
		t.Errorf("%+v", v)
	}
}

// What the policy allows of encrypted DNS holds for a yes that is assumed.
func TestExtensionFailedKeepsOwnDNS(t *testing.T) {
	off := false
	c := config.Default()
	c.BlockDoT = config.BlockAlways
	c.Tunnels = []config.Tunnel{{ID: "a", Name: "a", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "A", Enabled: true, Tunnels: []string{"a"}, Apps: []string{"name:curl"}, Domains: []string{"extension:x"},
		Leak: config.Leak{OwnDoT: true, BlockDoT: &off}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	f := Flow{App: config.App{Path: "/usr/bin/curl"}, Dst: netip.MustParseAddr("203.0.113.7"), Network: "tcp", Port: 853}
	for _, say := range []map[string]ruleset.Says{nil, {"x": {Yes: true}}} {
		if v, _ := told(New(c, nil), f, say); v.Action != config.ActionTunnel {
			t.Errorf("%v: %+v", say, v)
		}
	}
}
