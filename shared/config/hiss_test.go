package config

import (
	"strings"
	"testing"
)

func inHiss(p Policy, lists ...RuleList) *Config {
	c := Default()
	c.Tunnels = []Tunnel{{ID: "t", Type: TypeWireGuard, Enabled: true}}
	p.ID, p.Name, p.Enabled, p.Tunnels = 1, "p", true, []string{"t"}
	c.RuleLists = lists
	for _, l := range lists {
		p.Lists = append(p.Lists, l.Name)
	}
	c.Policies = []Policy{p}
	return c
}

func TestIsHiss(t *testing.T) {
	for text, want := range map[string]bool{"@rules 2": true, "\n\n @rules 2\na.example": true, "\ufeff@rules 2": true, "@rules 7": true, "a.example": false, "": false, "a.example\n@rules 2": false} {
		if IsHiss(strings.Split(text, "\n")) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}

func TestChecksHiss(t *testing.T) {
	v2 := func(lines ...string) []string { return append([]string{"@rules 2"}, lines...) }
	old := RuleList{Name: "old", Domains: []string{"drop:ads.example", "# x", "!bank.example"}, ASNs: []int{64500}, CIDRs: []string{"10.0.0.0/8"}}
	for _, x := range []struct {
		c    *Config
		want string // in the error; "": none
	}{
		{inHiss(Policy{Domains: v2("a.example -> route", `app("curl", children: 2) and b.example -> drop`)}), ""},
		{inHiss(Policy{Domains: v2()}), ""},
		{inHiss(Policy{Domains: v2("a.example -> route"), Apps: []string{"name:curl"}}, old), ""},
		{inHiss(Policy{Domains: v2("a.example"), AllTraffic: true}), ""},
		{inHiss(Policy{Domains: v2("a.example", "", "a.example -> dorp")}), "line 4"},
		{inHiss(Policy{Domains: []string{"@rules 3", "a.example"}}), "line 1"},
		{inHiss(Policy{Domains: []string{"a.example", "@rules 2"}}), "@rules"},
		{inHiss(Policy{Domains: v2("a.example"), CIDRs: []string{"10.0.0.0/8"}}), "among the rules"},
		{inHiss(Policy{Domains: v2("a.example"), RulesHere: &RulesHere{Domains: []string{"a.example"}}}), "on this device only"},
		{inHiss(Policy{Domains: v2("a.example"), Apps: []string{"[tag=x;route=false]:curl"}}), "only names an app"},
		{inHiss(Policy{Domains: v2("a.example"), MITM: []string{"a.example"}}), "interception"},
		{inHiss(Policy{Domains: v2("a.example"), MITMAuto: true}), "interception"},
		{inHiss(Policy{Domains: v2(`app("/a[") -> route`)}), "bad pattern"},
		{inHiss(Policy{Domains: v2(`app("device:x") -> route`)}), "device(...)"},
		{inHiss(Policy{Domains: v2(`app() -> route`)}), "needs the name"},
		{inHiss(Policy{Domains: v2("a.example")}, RuleList{Name: "l", Domains: []string{"app[tag=x]:b.example"}}), `rule list "l"`},
		{inHiss(Policy{Domains: v2("a.example")}, RuleList{Name: "l", Domains: v2("b.example ->")}), "line 2"},
		{inHiss(Policy{Domains: v2("a.example")}, RuleList{Name: "l", Domains: v2("b.example"), ASNs: []int{1}}), "among the rules"},
		{inHiss(Policy{Domains: v2("var a = 1")}, RuleList{Name: "l", Domains: v2("var a = 2")}), "var a"},
		{inHiss(Policy{Domains: []string{"a.example"}}, RuleList{Name: "l", Domains: v2("b.example")}), "change the policy to version 2"},
	} {
		err := x.c.Validate()
		if (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q %v: %v, want %q", x.c.Policies[0].Domains, x.c.RuleLists, err, x.want)
		}
	}
}

// What an older program reads out of a policy in Hiss is an error, and never a
// policy without rules.
func TestOlderRefuse(t *testing.T) {
	if err := checkRules([]string{"@rules 2", "a.example -> drop"}, nil, nil); err == nil {
		t.Error("version 1 takes it")
	}
}

func TestHissTexts(t *testing.T) {
	c := inHiss(Policy{Domains: []string{"@rules 2", "var switched_1 = true", "a.example"}},
		RuleList{Name: "one", Domains: []string{"route[ttl=-1;set=toggle]:sw.example"}},
		RuleList{Name: "two", Domains: []string{"@rules 2", "b.example"}},
		RuleList{Name: "three", Domains: []string{"drop:c.example"}, CIDRs: []string{"10.0.0.0/8"}, ASNs: []int{64500}})
	texts, err := c.HissTexts(c.Policies[0])
	if err != nil || len(texts) != 3 || !strings.Contains(texts[1], "b.example") {
		t.Fatal(texts, err)
	}
	for _, want := range []string{"var switched_1_2", "c.example -> drop", "10.0.0.0/8", "AS64500"} {
		if !strings.Contains(texts[2], want) {
			t.Errorf("no %q in %s", want, texts[2])
		}
	}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	if d, a, n := c.SavedRules(c.Policies[0]); len(d)+len(a)+len(n) > 0 {
		t.Error("rules of version 1:", d, a, n)
	}
}

// A list in version 1 does the same for a policy in Hiss, for as long.
func TestListsKeepSessions(t *testing.T) {
	c := inHiss(Policy{Domains: []string{"@rules 2", "a.example"}}, RuleList{Name: "l", Domains: []string{"route:b.example", "drop:cidr:2001:db8::/32"}})
	texts, err := c.HissTexts(c.Policies[0])
	if err != nil || !strings.Contains(texts[1], "for: 10m") || !strings.Contains(texts[1], "2001:db8::/32 -> drop") {
		t.Error(texts, err)
	}
}

func TestRouterMattersForNetworks(t *testing.T) {
	for rule, want := range map[string]bool{`a.example and network("Home") -> drop`: true, `on leave("Home") -> set($x, true)`: true, "a.example": false} {
		c := inHiss(Policy{Domains: []string{"@rules 2", "var x = false", rule}})
		if c.RouterMatters() != want {
			t.Errorf("%s: %v", rule, !want)
		}
	}
}

func TestOnlyHereInHiss(t *testing.T) {
	was := inHiss(Policy{Domains: []string{"@rules 2", "a.example"}, OnlyHere: true})
	c := inHiss(Policy{Domains: []string{"@rules 2", "a.example"}, OnlyHere: true})
	c.Policies = append(c.Policies, Policy{ID: 2, Name: "new", Tunnels: []string{"t"}, Domains: []string{"@rules 2", "b.example"}})
	c.KeepOnlyHere(was)
	if err := c.Validate(); err != nil || c.Policies[1].RulesHere != nil || !c.Policies[0].OnlyHere {
		t.Error(err, c.Policies[1].RulesHere)
	}
	// Rules that were only here are not told to other devices by a change of version.
	was = inHiss(Policy{Domains: []string{"a.example", "b.example"}, RulesHere: &RulesHere{Domains: []string{"b.example"}}})
	c = inHiss(Policy{Domains: []string{"@rules 2", "a.example", "b.example"}})
	c.KeepOnlyHere(was)
	if err := c.Validate(); err == nil {
		t.Error("the mark is gone")
	}
}

func TestExtensionsIn(t *testing.T) {
	for _, lines := range [][]string{{"extension:guard"}, {"@rules 2", `const x = "guard"`, `a.example and extension($x) == "yes" -> route`}} {
		if got := ExtensionsIn(lines); len(got) != 1 || got[0] != "guard" {
			t.Errorf("%q: %q", lines, got)
		}
	}
}
