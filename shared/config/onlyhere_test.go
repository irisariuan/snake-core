package config

import (
	"reflect"
	"slices"
	"testing"
)

func onlyHereConfig() *Config {
	c := Default()
	c.Folders = []Folder{{Name: "Here", OnlyHere: true}, {Name: "All"}}
	c.Policies = []Policy{
		{ID: 1, Name: "a", Enabled: true, OnlyHere: true, Action: ActionDirect, Domains: []string{"a.example"}},
		{ID: 2, Name: "b", Enabled: true, Folder: "Here", Action: ActionDirect, Domains: []string{"b.example"}},
		{ID: 3, Name: "c", Enabled: true, Action: ActionDirect, Domains: []string{"c.example", "here.example"}, RulesHere: &RulesHere{Domains: []string{"here.example", "gone.example"}, MITM: []string{"gone.example"}}},
	}
	c.RuleLists = []RuleList{{Name: "l", OnlyHere: true}, {Name: "m"}}
	c.MITMLists = []MITMList{{Name: "l", OnlyHere: true}}
	c.Extensions = []Extension{{Name: "x", OnlyHere: true}}
	c.Profiles = []Profile{{ID: 1, Name: "p", OnlyHere: true}}
	c.Exits = []Exit{{ID: "e1", Name: "e", Kind: ExitDirect, OnlyHere: true}}
	return c
}

// unmarked is what a program sends that does not know the marks.
func unmarked(_ *Config) *Config {
	n := onlyHereConfig()
	n.Folders[0].OnlyHere, n.RuleLists[0].OnlyHere, n.MITMLists[0].OnlyHere = false, false, false
	n.Extensions[0].OnlyHere, n.Profiles[0].OnlyHere, n.Exits[0].OnlyHere = false, false, false
	for i := range n.Policies {
		n.Policies[i].OnlyHere, n.Policies[i].RulesHere = false, nil
	}
	return n
}

func TestKeepOnlyHere(t *testing.T) {
	was := onlyHereConfig()
	c := unmarked(was)
	c.KeepOnlyHere(was)
	kept := onlyHereConfig()
	// Its folder's mark, and without the lines that it does not have.
	kept.Policies[1].OnlyHere, kept.Policies[2].RulesHere = true, &RulesHere{Domains: []string{"here.example"}}
	if !reflect.DeepEqual(c, kept) {
		t.Errorf("an older program took the marks away: %+v", c)
	}
	c = unmarked(was)
	c.OnlyHereKnown = true
	c.KeepOnlyHere(was)
	want := unmarked(was)
	if !reflect.DeepEqual(c, want) {
		t.Errorf("a program that knows the marks could not take them away: %+v", c)
	}
	// An older program gives the folder another name.
	c = unmarked(was)
	c.Folders[0].Name, c.Policies[1].Folder = "New", "New"
	c.KeepOnlyHere(was)
	if !c.Policies[1].OnlyHere || c.Policies[2].OnlyHere {
		t.Errorf("a policy of the folder was given away: %+v", c.Policies)
	}
}

// What an older program edits, renames or takes apart stays here.
func TestKeepOnlyHereAfterEdits(t *testing.T) {
	was := onlyHereConfig()
	was.Folders = append(was.Folders, Folder{Name: "Sub", Parent: "Here"})
	was.Policies[1].Folder = "Sub"
	c := unmarked(was)
	c.Folders = []Folder{{Name: "New"}, {Name: "All"}, {Name: "Sub", Parent: "New"}}
	c.Policies[1].Folder = "Sub"
	c.RuleLists[0].Name, c.MITMLists[0].Name, c.Extensions[0].Name = "l2", "l2", "x2"
	c.Policies[2].Domains = []string{"c.example", "edited.example"}
	c.KeepOnlyHere(was)
	if !c.Folders[0].OnlyHere || c.Folders[1].OnlyHere || !c.Folders[2].OnlyHere || !c.Policies[1].OnlyHere {
		t.Errorf("folders: %+v, policy %+v", c.Folders, c.Policies[1])
	}
	if !c.RuleLists[0].OnlyHere || c.RuleLists[1].OnlyHere || !c.MITMLists[0].OnlyHere || !c.Extensions[0].OnlyHere {
		t.Errorf("lists: %+v %+v %+v", c.RuleLists, c.MITMLists, c.Extensions)
	}
	if h := c.Policies[2].RulesHere; h == nil || !slices.Equal(h.Domains, []string{"edited.example"}) {
		t.Errorf("an edited line was given away: %+v", h)
	}
}

func TestRulesOfSeveralLines(t *testing.T) {
	drop := func(s string) []string { return []string{"drop:(", s, ")"} }
	text := func(s string) string { return "drop:(\n" + s + "\n)" }
	was := []string{"drop:(", "a", ")", "drop:(", "b", ")", "priv"}
	for name, tt := range map[string]struct{ now, want []string }{
		"as it was":       {was, []string{text("b"), "priv"}},
		"deleted":         {slices.Concat(drop("a"), []string{"priv"}), []string{"priv"}},
		"edited":          {slices.Concat(drop("a"), drop("c"), []string{"priv"}), []string{text("c"), "priv"}},
		"one more behind": {slices.Concat(was, drop("d")), []string{text("b"), "priv"}},
		"first":           {slices.Concat(drop("b"), drop("a")), []string{text("b")}},
		"twice":           {slices.Concat([]string{"priv"}, was), []string{"priv", text("b")}},
		"in a rule":       {slices.Concat(was, drop("priv")), []string{text("b"), "priv"}},
	} {
		old := &Config{Policies: []Policy{{ID: 1, Domains: was, RulesHere: &RulesHere{Domains: []string{text("b"), "priv"}}}}}
		c := &Config{Policies: []Policy{{ID: 1, Domains: tt.now}, {ID: 2, Domains: []string{"priv", "x"}}}}
		c.KeepOnlyHere(old)
		if h := c.Policies[0].RulesHere; h == nil || !slices.Equal(h.Domains, tt.want) {
			t.Errorf("%s: %+v, want %q", name, h, tt.want)
		}
		// A new policy that took one over.
		if h := c.Policies[1].RulesHere; h == nil || !slices.Equal(h.Domains, []string{"priv"}) {
			t.Errorf("%s: moved: %+v", name, h)
		}
	}
}

// A copy of a policy that is only here, or of one of its rules.
func TestCopiedFromOnlyHere(t *testing.T) {
	was := onlyHereConfig()
	c := unmarked(was)
	c.Policies = append(c.Policies, Policy{ID: 4, Name: "a copy", Domains: []string{"a.example"}})
	c.Policies[2].Domains = append(c.Policies[2].Domains, "b.example")
	c.KeepOnlyHere(was)
	if h := c.Policies[3].RulesHere; h == nil || !slices.Equal(h.Domains, []string{"a.example"}) {
		t.Errorf("the copy: %+v", h)
	}
	if h := c.Policies[2].RulesHere; h == nil || !slices.Equal(h.Domains, []string{"here.example", "b.example"}) {
		t.Errorf("the rule: %+v", h)
	}
}

// Exits and profiles that are made of what is only here are only here too.
func TestMadeOnlyHere(t *testing.T) {
	c := Default()
	c.UseExits = true
	c.Tunnels = []Tunnel{{ID: "t1", Name: "One", Type: TypeWireGuard}}
	c.Exits = []Exit{{ID: "e1", Name: "Private", Tunnels: []string{"t1"}, OnlyHere: true}}
	c.Policies = []Policy{
		{ID: 1, Name: "a", Enabled: true, OnlyHere: true, Exit: "e1", Action: ActionTunnel, Tunnels: []string{"t1"}, Domains: []string{"a.example"}},
		{ID: 2, Name: "b", Enabled: true, Action: ActionTunnel, Tunnels: []string{"t1"}, Domains: []string{"b.example"}},
	}
	was := *c
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Exits) != 1 || c.Policies[1].Exit != "e1" {
		t.Errorf("a second exit was made: %+v", c.Exits)
	}
	n := was
	n.UseExits, n.Exits = false, nil
	n.Policies = slices.Clone(was.Policies)
	n.Policies[0].Exit, n.Policies[0].OnlyHere = "", false
	n.Policies[0].Leak.DNSServer = "10.9.8.7"
	n.KeepExits(c)
	n.KeepOnlyHere(c)
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	if e, ok := n.Exit(n.Policies[0].Exit); !ok || e.ID == "e1" || !e.OnlyHere {
		t.Errorf("the exit of a policy that is only here: %+v", e)
	}
}

func TestRulesHereSpaces(t *testing.T) {
	c := onlyHereConfig()
	c.Policies[2].MITM, c.Policies[2].RulesHere = []string{"secret.example "}, &RulesHere{MITM: []string{"secret.example "}}
	for range 2 {
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if h := c.Policies[2].RulesHere; h == nil || !slices.Equal(h.MITM, c.Policies[2].MITM) {
			t.Errorf("got %+v", h)
		}
	}
}

func TestValidateTidiesRulesHere(t *testing.T) {
	c := onlyHereConfig()
	c.OnlyHereKnown = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.OnlyHereKnown || !c.Policies[0].OnlyHere {
		t.Error("marks after Validate")
	}
	if want := (&RulesHere{Domains: []string{"here.example"}}); !reflect.DeepEqual(c.Policies[2].RulesHere, want) {
		t.Errorf("got %+v", c.Policies[2].RulesHere)
	}
	c.Policies[2].Domains = []string{"c.example"}
	if err := c.Validate(); err != nil || c.Policies[2].RulesHere != nil {
		t.Errorf("got %+v, %v", c.Policies[2].RulesHere, err)
	}
}
