package config

import (
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// What version 2.1 can say and Snake does not do is refused, and keeps no settings from
// being used that have it already.
func TestNotYet(t *testing.T) {
	for _, x := range []struct {
		tab  bool
		text string
		not  string
	}{
		{false, "a.example -> redirect(x.example, port: 8443)", ""},
		{false, "a.example -> redirect(x.example else y.example)", ""},
		{false, "on join(\"Home\") -> turn_off(\"X\")", ""},
		{false, "on join(\"Home\") -> set($v, 1)\nvar v = 0", ""},
		{false, "a.example\n@place mitm {\n  a.example -> drop\n}", ""},
		{false, "a.example\n@place mitm {\n  a.example -> dropp\n}", "dropp"},
		{false, "a.example -> redirect(x.example)\non time(22:00) -> turn_on(\"X\")", ""},
		{true, "a.example -> record", "@place mitm"},
		{true, "a.example", "@place mitm"},
		{true, "@place mitm\nexample.com -> run(\"Kids\", in: request) then set($v, 1)\nvar v = 0", "run"},
		{false, "@place mitm {\n  example.com -> run(\"Kids\", in: request) then set($v, 1)\n}\nvar v = 0", "run"},
		{true, "@place mitm\nexample.com -> run(\"Kids\", in: request), record", ""},
		{true, "@place mitm\nexample.com -> drop", ""},
	} {
		text := "@rules 2.1\n" + x.text
		lines := strings.Split(text, "\n")
		c := Default()
		c.Policies = []Policy{{ID: 1, Name: "p", Action: ActionDirect, Domains: lines}}
		if x.tab {
			c.Policies[0].Domains, c.Policies[0].MITM = []string{"@rules 2.1"}, lines
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "one text") {
				t.Errorf("%s: a tab: %v", x.text, err)
			}
			c.Policies[0].From = &Origin{}
			if _, errs := interception.Compile(text, nil); len(errs) > 0 {
				t.Errorf("%s: %v", x.text, errs)
			}
		} else if _, errs := ruleset.CompileHiss(text, nil); len(errs) > 0 {
			t.Errorf("%s: %v", x.text, errs)
		}
		err := c.Validate()
		if (err != nil) != (x.not != "") || err != nil && !strings.Contains(err.Error(), x.not) {
			t.Errorf("%s: %v", x.text, err)
		}
		if err := TabMistake(c.Policies[0].MITM); x.tab && (err != nil) != (x.not == "@place mitm") {
			t.Errorf("%s: as a mistake: %v", x.text, err)
		}
		if err := c.ValidateAfter(c); err != nil {
			t.Errorf("%s: saved already: %v", x.text, err)
		}
	}
	if err := NotYet("@rules 2\na.example", &hiss.Set{}, hiss.Connections); err != nil {
		t.Error(err)
	}
}

// A site that a rule leads to one of several places needs interception if one of them is
// another name.
func TestNeedsElse(t *testing.T) {
	c := Default()
	c.MITM.On = true
	for to, want := range map[string]int{"192.0.2.1 else 192.0.2.2": 0, "192.0.2.1 else x.example": 1, "x.example else 192.0.2.1": 1} {
		p := Policy{ID: 1, Name: "p", Enabled: true, Domains: []string{"@rules 2.1", "a.example -> redirect(" + to + ")"}}
		c.Policies = []Policy{p}
		if got, err := c.MITMNeeds(p); err != nil || len(got) != want {
			t.Errorf("%s: %v %v", to, got, err)
		}
	}
}
