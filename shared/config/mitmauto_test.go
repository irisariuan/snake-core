package config

import (
	"slices"
	"testing"
)

func TestMITMNeeds(t *testing.T) {
	c := Default()
	c.MITM.On = true
	c.RuleLists = []RuleList{{Name: "own", Domains: []string{"redirect:list.test;to:b.test"}}}
	c.MITMLists = []MITMList{{Name: "out", Lines: []string{"!never.test"}}}
	p := Policy{ID: 1, Name: "A", Action: ActionDirect, Lists: []string{"own"}, MITMLists: []string{"out"}, MITM: []string{"record:listed.test/x", "=half.test"},
		Domains: []string{"plain.test", "redirect:Example.com;to:b.test", "redirect[mode=connect]:listed.test;to:b.test", "redirect:never.test;to:b.test",
			"redirect:192.0.2.0/24;to:b.test", "app:(name:curl):redirect:=one.test;to:192.0.2.1", "redirect:half.test;to:b.test", "redirect:*.wild.test;to:b.test", "!x.test", "drop:y.test",
			"redirect:example.com;to:b.test", "redirect:wrong"}}
	states := func() (out []string) {
		for _, n := range c.MITMNeeds(p) {
			out = append(out, n.Site+" "+n.State)
		}
		return out
	}
	want := []string{"example.com needed", "listed.test listed", "never.test left_out", "192.0.2.0/24 address", "=one.test needed", "half.test needed", "*.wild.test needed", "example.com needed", "list.test needed"}
	if got := states(); !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	if got := c.SiteLines(p); !slices.Equal(got, []string{"record:listed.test/x", "=half.test", "!never.test"}) {
		t.Errorf("off: %q", got)
	}
	p.MITMAuto = true
	for i := range want {
		if n := len(want[i]) - len("needed"); want[i][n:] == "needed" {
			want[i] = want[i][:n] + "auto"
		}
	}
	if got := states(); !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	// The lines of the lists before keep their places, which rules are named by.
	if got := c.SiteLines(p); !slices.Equal(got, []string{"record:listed.test/x", "=half.test", "!never.test", "example.com", "listed.test", "never.test", "=one.test", "half.test", "*.wild.test", "list.test"}) {
		t.Errorf("on: %q", got)
	}
	p.MITMHeld = true
	if got := c.MITMNeeds(p)[0].State; got != NeedHeld {
		t.Error(got)
	}
	p.MITMHeld, c.MITM.On = false, false
	if got := c.MITMNeeds(p)[0].State; got != NeedOff {
		t.Error(got)
	}
	p.AllTraffic = true // its rules are not used
	if got := c.MITMNeeds(p); len(got) != 0 || len(c.SiteLines(p)) != 3 {
		t.Errorf("%v", got)
	}
}

func TestMITMNeedsPatterns(t *testing.T) {
	c := Default()
	c.MITM.On = true
	for _, tc := range [][3]string{
		{"~word", "~word", NeedListed}, {"~word", "**", NeedListed}, {"~word", "*", NeedListed}, {"~word", "!~word", NeedLeftOut}, {"~word", "word.test", NeedLines},
		{"/a[0-9]+/", "/a[0-9]+/", NeedListed}, {".sub.test", "sub.test", NeedListed}, {"sub.test", ".sub.test", NeedLines}, {"sub.test", "drop:*;text:x", NeedLines},
		{"a.sub.test", "!sub.test", NeedLeftOut}, {"~word", "!other.test", NeedLines},
	} {
		p := Policy{MITM: []string{tc[1]}, Domains: []string{"redirect:" + tc[0] + ";to:b.test"}}
		if got := c.MITMNeeds(p); len(got) != 1 || got[0].State != tc[2] {
			t.Errorf("%v: %+v", tc, got)
		}
	}
}

// What may come to be opened by itself waits like a list does.
func TestMITMAutoHeld(t *testing.T) {
	c := Default()
	c.MITM.On = true
	c.Policies = []Policy{{ID: 1, UID: "u", Name: "A", Action: ActionDirect, MITMAuto: true}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Intercepts()) != 0 {
		t.Error("nothing needs it, and it has a list")
	}
	now := *c
	now.Policies = []Policy{c.Policies[0]}
	now.Policies[0].Domains = []string{"redirect:a.test;to:b.test"}
	if got := now.Intercepts(); len(got) != 1 || !slices.Equal(got[1].Lines, []string{"a.test"}) {
		t.Errorf("%v", got)
	}
	now.HoldRedirects(c, func(Policy) Policy { return c.Policies[0] })
	if err := now.Validate(); err != nil || !now.Policies[0].MITMHeld || len(now.Intercepts()) != 0 {
		t.Errorf("%v %+v", err, now.Policies[0])
	}
}
