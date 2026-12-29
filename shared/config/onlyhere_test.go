package config

import (
	"reflect"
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
	if !reflect.DeepEqual(c, was) {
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
