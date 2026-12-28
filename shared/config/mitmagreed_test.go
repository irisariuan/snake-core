package config

import (
	"encoding/json"
	"slices"
	"testing"
)

// What was agreed to goes on while the new rules wait.
func TestMITMAgreed(t *testing.T) {
	rule := ContentRule{Sites: []string{"old.test"}, Direction: "download", Where: "body", Pattern: "x", Action: "block"}
	c := Default()
	c.MITM.On = true
	c.MITMLists = []MITMList{{Name: "L", Lines: []string{"list.test"}}}
	c.Policies = []Policy{{ID: 1, UID: "u", Name: "A", Action: ActionDirect, MITM: []string{"new.test"}, MITMLists: []string{"L"}, MITMHeld: true,
		MITMAgreed: &MITMAgreed{Lines: []string{" old.test ", ""}, Content: []ContentRule{rule}}}}
	check := func() {
		t.Helper()
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	check()
	if got := c.Intercepts(); len(got) != 1 || !slices.Equal(got[1].Lines, []string{"old.test"}) || len(got[1].Content) != 1 {
		t.Fatalf("%v", got)
	}
	b, _ := json.Marshal(c)
	again := Default()
	if err := json.Unmarshal(b, again); err != nil || !SameAgreed(again.Policies[0].MITMAgreed, c.Policies[0].MITMAgreed) || SameAgreed(nil, c.Policies[0].MITMAgreed) {
		t.Errorf("%v %s", err, b)
	}
	// What cannot be used is left out, not refused.
	for _, bad := range []*MITMAgreed{{}, {Redirects: []string{"x"}}, {Lines: []string{"drop:"}}, {Lines: []string{"a.test"}, Content: []ContentRule{{}}}} {
		c.Policies[0].MITMAgreed = bad
		if check(); c.Policies[0].MITMAgreed != nil || len(c.Intercepts()) != 0 {
			t.Errorf("%+v", bad)
		}
	}
	// With the yes it goes.
	c.Policies[0].MITMAgreed, c.Policies[0].MITMHeld = &MITMAgreed{Lines: []string{"old.test"}}, false
	if check(); c.Policies[0].MITMAgreed != nil || !slices.Equal(c.Intercepts()[1].Lines, []string{"new.test", "list.test"}) {
		t.Errorf("%+v", c.Policies[0])
	}
}

// Where a redirect: rule leads that nobody agreed to is not shown under the
// old name, whatever the lines agreed to say.
func TestMITMAgreedRedirects(t *testing.T) {
	c := Default()
	c.MITM.On = true
	for _, tc := range []struct {
		rules, lines []string
		auto         bool
		own, led     []string
	}{
		{[]string{"redirect:a.test;to:b.test"}, []string{"*"}, false, []string{"*"}, nil},
		{[]string{"redirect:a.test;to:b.test"}, nil, true, nil, []string{"a.test"}},
		{[]string{"redirect:a.test;to:evil.test"}, nil, true, nil, []string{"!a.test"}},
		{[]string{"redirect:a.test;to:evil.test"}, []string{"*"}, false, []string{"*"}, []string{"*", "!a.test"}},
		{[]string{"redirect:a.test;to:b.test", "redirect:c.test;to:d.test", "app:(name:curl):redirect:c.test;to:e.test"}, []string{"x.test"}, true, []string{"x.test"}, []string{"x.test", "a.test", "!c.test"}},
		{[]string{"redirect:~word;to:b.test"}, []string{"*"}, false, []string{"*"}, []string{"*", "!~word"}},
		{[]string{"redirect:203.0.113.0/24;to:b.test"}, []string{"*"}, true, []string{"*"}, []string{}},
		{[]string{"redirect:c.test;to:192.0.2.1"}, []string{"*"}, false, []string{"*", "!c.test"}, nil},
		{[]string{"redirect:203.0.113.0/24;to:192.0.2.1"}, []string{"*"}, false, nil, nil},
		{[]string{"redirect:c.test;to:192.0.2.1", "redirect:e.test;to:f.test"}, []string{"*"}, false, []string{"*", "!c.test"}, []string{"*", "!c.test", "!e.test"}},
	} {
		c.Policies = []Policy{{ID: 1, UID: "u", Name: "A", Action: ActionDirect, Domains: tc.rules, MITM: []string{"new.test"}, MITMAuto: true, MITMHeld: true,
			MITMAgreed: &MITMAgreed{Lines: tc.lines, Auto: tc.auto, Redirects: []string{"redirect:a.test;to:b.test"}}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		got := c.Intercepts()
		led, there := got[Led(1)]
		if use := c.LinesInUse(c.Policies[0]); !slices.Equal(use, tc.own) {
			t.Errorf("%v: in use %v", tc, use)
		}
		if !slices.Equal(got[1].Lines, tc.own) || !slices.Equal(led.Lines, tc.led) || there != (tc.led != nil) {
			t.Errorf("%v: %v", tc, got)
		}
	}
}

func TestMITMNeedsAgreed(t *testing.T) {
	c := Default()
	c.MITM.On = true
	p := Policy{MITM: []string{"!gone.test"}, MITMAuto: true, MITMHeld: true, Domains: []string{"redirect:a.test;to:b.test", "redirect:c.test;to:d.test", "redirect:gone.test;to:b.test"},
		MITMAgreed: &MITMAgreed{Auto: true, Redirects: []string{"redirect:a.test;to:b.test", "redirect:gone.test;to:b.test"}}}
	states := func() (out []string) {
		got, err := c.MITMNeeds(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range got {
			out = append(out, n.State)
		}
		return
	}
	if got := states(); !slices.Equal(got, []string{NeedAuto, NeedHeld, NeedAuto}) {
		t.Error(got)
	}
	p.MITMAuto = false
	if got := states(); !slices.Equal(got, []string{NeedAuto, NeedLines, NeedAuto}) {
		t.Error(got)
	}
	p.MITMAuto, p.MITMAgreed = true, nil
	if got := states(); !slices.Equal(got, []string{NeedHeld, NeedHeld, NeedLeftOut}) {
		t.Error(got)
	}
}
