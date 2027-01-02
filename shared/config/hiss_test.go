package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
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
		{inHiss(Policy{Domains: v2("on time(22:00) -> turn_on('p')")}), ""},
		{inHiss(Policy{From: &Origin{}, Domains: v2("on time(22:00) -> turn_on('p')")}), "from a router"},
		{inHiss(Policy{Domains: v2("a.example")}, RuleList{Name: "l", Domains: v2("on time(22:00) -> turn_off('p')")}), "a rule list cannot"},
		{inHiss(Policy{Domains: v2("a.example -> route"), Apps: []string{"name:curl"}}, old), ""},
		{inHiss(Policy{Domains: v2("a.example"), AllTraffic: true}), ""},
		{inHiss(Policy{Domains: v2("a.example", "", "a.example -> dorp")}), "line 4"},
		{inHiss(Policy{Domains: []string{"@rules 3", "a.example"}}), "line 1"},
		{inHiss(Policy{Domains: []string{"a.example", "@rules 2"}}), "@rules"},
		{inHiss(Policy{Domains: v2("a.example"), CIDRs: []string{"10.0.0.0/8"}}), "among the rules"},
		{inHiss(Policy{Domains: v2("a.example"), RulesHere: &RulesHere{Domains: []string{"a.example"}}}), "on this device only"},
		{inHiss(Policy{Domains: v2("a.example"), Apps: []string{"[tag=x;route=false]:curl"}}), "only names an app"},
		{inHiss(Policy{Domains: v2("a.example"), MITM: []string{"a.example"}}), "MITM tab is in version 1"},
		{inHiss(Policy{Domains: v2("a.example"), MITMAuto: true}), ""},
		{inHiss(Policy{Domains: v2("a.example"), MITM: v2("*", "a.example/ads -> drop")}), ""},
		{inHiss(Policy{MITM: v2("a.example")}), ""},
		{inHiss(Policy{Domains: []string{"a.example"}, MITM: v2("a.example")}), "MITM tab is in version 2"},
		{inHiss(Policy{From: &Origin{}, MITM: v2("a.example")}), "from a router"},
		{inHiss(Policy{Domains: v2("a.example"), MITM: v2("a.example", "a.example -> route")}), "line 3"},
		{inHiss(Policy{Domains: v2("a.example"), MITM: v2(`app("/a[") and a.example -> drop`)}), "bad pattern"},
		{inHiss(Policy{Domains: v2("a.example"), MITM: v2("a.example"), RulesHere: &RulesHere{MITM: []string{"a.example"}}}), "on this device only"},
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
	if err != nil || len(texts.All) != 3 || !strings.Contains(texts.All[1], "b.example") {
		t.Fatal(texts, err)
	}
	for _, want := range []string{"var switched_1_2", "c.example -> drop", "10.0.0.0/8", "AS64500"} {
		if !strings.Contains(texts.All[2], want) {
			t.Errorf("no %q in %s", want, texts.All[2])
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
	if err != nil || !strings.Contains(texts.All[1], "for: 10m") || !strings.Contains(texts.All[1], "2001:db8::/32 -> drop") {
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

// Which MITM tab in Hiss is in use, and what it is while it waits for a yes.
func TestInterceptsHiss(t *testing.T) {
	v2 := func(lines ...string) []string { return append([]string{"@rules 2"}, lines...) }
	text := func(lines ...string) string { return strings.Join(v2(lines...), "\n") }
	redirect := "old.example -> redirect(new.example)"
	for name, x := range map[string]struct {
		p    Policy
		want string // "": nothing is opened
		star bool
		auto bool
	}{
		"plain":        {Policy{Domains: v2("a.example"), MITM: v2("b.example")}, text("b.example"), false, false},
		"star":         {Policy{Domains: v2("a.example"), MITM: v2("*")}, text("*"), true, false},
		"auto":         {Policy{Domains: v2(redirect), MITMAuto: true}, text(), false, true},
		"unused rules": {Policy{Domains: v2("a.example"), AllTraffic: true, MITM: v2("*")}, text("*"), true, false},
		"none":         {Policy{Domains: v2("a.example")}, "", false, false},
		"held":         {Policy{Domains: v2("a.example"), MITM: v2("b.example"), MITMHeld: true}, "", false, false},
		"agreed":       {Policy{Domains: v2("a.example"), MITM: v2("b.example"), MITMHeld: true, MITMAgreed: &MITMAgreed{Lines: v2("c.example")}}, text("c.example"), false, false},
		"agreed v1":    {Policy{Domains: v2("a.example"), MITM: v2("b.example"), MITMHeld: true, MITMAgreed: &MITMAgreed{Lines: []string{"c.example"}}}, "", false, false},
		"new redirect": {Policy{Domains: v2("a.example", redirect), MITM: v2("b.example"), MITMHeld: true,
			MITMAgreed: &MITMAgreed{Lines: v2("c.example")}}, "", false, false},
		"known redirect": {Policy{Domains: v2("a.example", redirect), MITM: v2("b.example"), MITMHeld: true,
			MITMAgreed: &MITMAgreed{Lines: v2("c.example"), Redirects: redirectsIn(v2("# moved", redirect))}}, text("c.example"), false, false},
		"changed redirect": {Policy{Domains: v2("a.example", "old.example -> redirect(evil.example)"), MITM: v2("b.example"), MITMHeld: true,
			MITMAgreed: &MITMAgreed{Lines: v2("c.example"), Redirects: redirectsIn(v2(redirect))}}, "", false, false},
	} {
		c := inHiss(x.p)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := c.Intercepts()[1]
		if strings.Join(got.Hiss, "\n") != x.want || (got.Rules != nil) != x.star || got.Auto != x.auto || len(got.Lines) > 0 {
			t.Errorf("%s: %+v", name, got)
		}
		if name == "unused rules" && len(got.Rules.Rules) > 0 {
			t.Error("* has the sites of rules that are not used")
		}
		if x.want != "" && !x.auto && strings.Join(c.LinesInUse(c.Policies[0]), "\n") != x.want {
			t.Errorf("%s: in use %q", name, c.LinesInUse(c.Policies[0]))
		}
	}
}

func TestNeedsHiss(t *testing.T) {
	v2 := func(lines ...string) []string { return append([]string{"@rules 2"}, lines...) }
	p := Policy{MITMAuto: true, MITM: v2("*.b.example", "!c.example"),
		Domains: v2("(a.example|x.b.example|c.example) and port == 443", "  -> redirect(new.example)", "d.example -> redirect(10.0.0.1)")}
	c := inHiss(p)
	c.MITM.On = true
	needs, err := c.MITMNeeds(c.Policies[0])
	got := map[string]string{}
	for _, n := range needs {
		if got[n.Site] = n.State; n.Rule != "(a.example|x.b.example|c.example) and port == 443 -> redirect(new.example)" {
			t.Error(n.Rule)
		}
	}
	if want := map[string]string{"a.example": NeedAuto, "x.b.example": NeedListed, "c.example": NeedLeftOut}; err != nil || !maps.Equal(got, want) {
		t.Errorf("%v, %v", got, err)
	}
}

func TestTabExtensions(t *testing.T) {
	for _, lines := range [][]string{
		{"@rules 2", "# x", "fn f(a: text) = -> run($a, on_fail: drop)", "a.example -> f(\"guard\")"},
		{"a.example", "extension:a.example;run:guard"},
	} {
		if got := TabExtensions(lines); len(got) != 1 || got[0] != "guard" {
			t.Errorf("%q: %q", lines, got)
		}
	}
}

// A tab that asks for the network has the device look where it is.
func TestTabAsksNetwork(t *testing.T) {
	tab := []string{"@rules 2", `network("Home") and a.example -> drop`}
	for _, p := range []Policy{{MITM: tab}, {MITMHeld: true, MITMAgreed: &MITMAgreed{Lines: tab}}} {
		if !inHiss(p).asksNetwork() {
			t.Errorf("%+v", p)
		}
	}
}

// Rules that an older Snake took and this one finds a mistake in do not keep the
// settings from being used or changed. Only what is new has to be right.
func TestKeepsRefusedHiss(t *testing.T) {
	bad := []string{"@rules 2", "a.example -> dorp"}
	for name, c := range map[string]*Config{
		"rules": inHiss(Policy{Domains: bad}),
		"tab":   inHiss(Policy{Domains: []string{"@rules 2", "a.example"}, MITM: bad}),
		"list":  inHiss(Policy{Domains: []string{"@rules 2", "a.example"}}, RuleList{Name: "l", Domains: bad}),
	} {
		if c.Validate() == nil {
			t.Errorf("%s: a new mistake is taken", name)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := c.Save(path); err != nil {
			t.Fatal(err)
		}
		was, err := Load(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		p := was.Policies[0]
		if got := [][]string{p.Domains, p.MITM}; !slices.Equal(got[0], c.Policies[0].Domains) || !slices.Equal(got[1], c.Policies[0].MITM) {
			t.Errorf("%s: became %q", name, got)
		}
		now, _ := Load(path)
		now.Policies[0].Enabled = false
		if err := now.ValidateAfter(was); err != nil {
			t.Errorf("%s: cannot be turned off: %v", name, err)
		}
		for _, lines := range []*[]string{&now.Policies[0].Domains, &now.Policies[0].MITM} {
			if len(*lines) > 0 {
				*lines = append(slices.Clone(*lines), "b.example -> dorp")
			}
		}
		if now.ValidateAfter(was) == nil {
			t.Errorf("%s: another mistake is taken", name)
		}
	}
	// Other mistakes still count.
	c := inHiss(Policy{Domains: bad, Lists: []string{"gone"}})
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("no JSON")
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("a list that does not exist")
	}
}

// Each text is judged by itself: one is corrected while another stays wrong, and what
// was right in one place can be wrong in another.
func TestKeepsRefusedHissEach(t *testing.T) {
	good, bad, bad2 := []string{"@rules 2", "a.example"}, []string{"@rules 2", "a.example -> dorp"}, []string{"@rules 2", "b.example -> dorp"}
	l := func(name string, lines []string) RuleList { return RuleList{Name: name, Domains: lines} }
	for name, x := range map[string]struct {
		was, now *Config
		ok       bool
	}{
		"one of two lists":          {inHiss(Policy{Domains: good}, l("a", bad), l("b", bad2)), inHiss(Policy{Domains: good}, l("a", []string{"@rules 2", "c.example"}), l("b", bad2)), true},
		"the policy, not its list":  {inHiss(Policy{Domains: bad}, l("a", bad2)), inHiss(Policy{Domains: []string{"@rules 2", "c.example"}}, l("a", bad2)), true},
		"the list, not the policy":  {inHiss(Policy{Domains: bad}, l("a", bad2)), inHiss(Policy{Domains: bad}, l("a", []string{"@rules 2", "c.example"})), true},
		"good rules, a broken list": {inHiss(Policy{Domains: good}, l("a", bad2)), inHiss(Policy{Domains: []string{"@rules 2", "c.example"}}, l("a", bad2)), true},
		"the list is gone":          {inHiss(Policy{Domains: bad}, l("a", good)), inHiss(Policy{Domains: bad}), true},
		"another list breaks":       {inHiss(Policy{Domains: good}, l("a", bad), l("b", good)), inHiss(Policy{Domains: good}, l("a", bad), l("b", bad2)), false},
		"from a list to the tab":    {inHiss(Policy{Domains: good}, l("a", bad)), inHiss(Policy{Domains: good, MITM: bad}), false},
		"rules that contradict": {inHiss(Policy{Domains: good}, l("a", []string{"@rules 2", "var x = 1"})),
			inHiss(Policy{Domains: []string{"@rules 2", "var x = 1", "a.example"}}, l("a", []string{"@rules 2", "var x = 1"})), false},
	} {
		if err := x.now.ValidateAfter(x.was); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Lines that wait for a yes, when nothing was agreed to before or Hiss refuses that.
func TestHeldInHiss(t *testing.T) {
	for _, a := range []*MITMAgreed{nil, {Lines: []string{"@rules 2", "a.example -> dorp"}}} {
		c := inHiss(Policy{MITM: []string{"@rules 2", "a.example"}, MITMHeld: true, MITMAgreed: a})
		path := filepath.Join(t.TempDir(), "config.json")
		if err := c.Save(path); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.LinesInUse(c.Policies[0]); got != nil {
			t.Error(got)
		}
		for _, x := range c.Intercepts() {
			if len(x.Hiss) > 0 {
				t.Error(x)
			}
		}
	}
}
