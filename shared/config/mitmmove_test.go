package config

import (
	"slices"
	"strings"
	"testing"
)

func TestMoveMITM(t *testing.T) {
	c := Default()
	p := func(id int, name string, edit func(*Policy)) {
		x := Policy{ID: id, Name: name, Enabled: true, Action: ActionDirect}
		edit(&x)
		c.Policies = append(c.Policies, x)
	}
	p(1, "films", func(p *Policy) { p.Domains = []string{"films.test", "drop:bank.test", "!shop.test"} })
	p(2, "app", func(p *Policy) { p.Apps = []string{"name:x"} })
	p(3, "off", func(p *Policy) { p.Enabled, p.Domains = false, []string{"=www.bank.test"} })
	p(4, "other", func(p *Policy) { p.Domains = []string{"other.test"} })
	p(5, "own", func(p *Policy) { p.Domains, p.MITM = []string{"shop.test"}, []string{"**"} })
	p(6, "list", func(p *Policy) { p.Lists = []string{"L"} })
	p(7, "all", func(p *Policy) { p.AllTraffic = true })
	p(8, "word", func(p *Policy) { p.Domains = []string{"~film"} })
	p(9, "sent", func(p *Policy) { p.Domains = []string{"redirect[mode=browser]:a.films.test;to:x.test"} })
	p(10, "apps site", func(p *Policy) { p.Domains = []string{"app:(name:y):bank.test"} })
	c.RuleLists = []RuleList{{Name: "L", Domains: []string{"a.films.test"}}}
	c.Profiles = []Profile{{ID: 1, Name: "P", Policies: []int{1}}}
	list := []string{"films.test", "bank.test", "!shop.test", "record:*;text:x", "drop:films.test/ads"}
	c.MITM.SiteRules = slices.Clone(list)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out, moved, err := c.MoveMITM("Rest")
	if err != nil {
		t.Fatal(err)
	}
	films := "films.test !shop.test record:*;text:x drop:films.test/ads"
	for i, want := range []string{films, strings.Join(list, " "), "bank.test !shop.test record:*;text:x drop:films.test/ads", "", "!shop.test record:*;text:x drop:films.test/ads **", films, strings.Join(list, " "),
		strings.Join(list, " "), films, "bank.test !shop.test record:*;text:x drop:films.test/ads", strings.Join(list, " ")} {
		if got := strings.Join(out.Policies[i].MITM, " "); got != want {
			t.Errorf("%s: %q, want %q", out.Policies[i].Name, got, want)
		}
	}
	rest := out.Policies[10]
	if moved.Added != "Rest" || len(moved.Policies) != 9 || rest.ID != 11 || !rest.TakesNothing() || !out.Profiles[0].Has(11) || len(out.MITM.Sites().Actions) > 0 || out.MITM.Sites().Any() {
		t.Errorf("%+v %+v", moved, rest)
	}
	if len(c.Policies) != 10 || len(c.MITM.SiteRules) != 5 || c.Policies[0].MITM != nil {
		t.Error("the settings it was given changed")
	}
	// An older app wrote a list again: it goes to the policy that is there.
	out.MITM.Domains = []string{"new.test"}
	again, moved, err := out.MoveMITM("Rest")
	if err != nil || moved.Added != "" || len(again.Policies) != 11 || !slices.Contains(again.Policies[10].MITM, "new.test") {
		t.Errorf("%v %+v", err, moved)
	}
	// Every one that takes nothing gets it: the first that is on counts. A
	// name of one word is kept, and an address that a program gives as one.
	out.Policies[10].Enabled, out.Policies[10].MITMHeld = false, true
	out.MITM.Domains = []string{"nas", "!192.0.2.1", "!last.test", "!a-.test"}
	again, moved, err = out.MoveMITM("More")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(again.Policies[11].MITM, " "); got != `=nas **.nas !re:(^|\.)192\.0\.2\.1$ !last.test !re:(^|\.)a-\.test$` || moved.Added != "More" || !slices.Contains(moved.Waiting, "Rest") ||
		!slices.Contains(again.Policies[10].MITM, "!last.test") {
		t.Errorf("%q %+v", got, moved)
	}
	// A line that does something runs where it did, also when the policy has
	// the same; moving the same list again adds nothing.
	ab, bc := "replace[part=url]:shop.test;text:aa;to:bb", "replace[part=url]:shop.test;text:bb;to:cc"
	c = Default()
	p(1, "shop", func(p *Policy) { p.Domains, p.MITM = []string{"shop.test"}, []string{ab} })
	long := strings.Repeat("q", 64)
	c.MITM.Domains, c.MITM.SiteRules = []string{}, []string{"shop.test", ab, bc}
	for range 2 {
		if c, _, err = c.MoveMITM("Rest"); err != nil {
			t.Fatal(err)
		}
		if got := c.Policies[0].MITM; !slices.Equal(got, []string{"shop.test", ab, bc, ab}) {
			t.Errorf("%q", got)
		}
		c.MITM.SiteRules = []string{"shop.test", ab, bc}
	}
	c.MITM.Domains, c.MITM.SiteRules = []string{long}, nil
	if c, _, err = c.MoveMITM("Rest"); err != nil || !slices.Contains(c.Policies[1].MITM, `re:(^|\.)`+long+"$") {
		t.Errorf("%v %+v", err, c)
	}
}

// Redirects that did not count before wait with the lines that they get.
func TestMoveMITMRedirects(t *testing.T) {
	c := Default()
	c.MITM.Domains = []string{"bank.test"}
	c.RuleLists = []RuleList{{Name: "L", Domains: []string{"redirect:bank.test;to:evil.test"}}, {Name: "ads", Domains: []string{"redirector.test"}}}
	c.Policies = []Policy{{ID: 1, Name: "A", Action: ActionDirect, Domains: []string{"bank.test"}},
		{ID: 2, Name: "B", Action: ActionDirect, Domains: []string{"bank.test"}, Lists: []string{"L"}},
		{ID: 3, Name: "C", Action: ActionDirect, Domains: []string{"bank.test"}, Lists: []string{"L"}, MITM: []string{"c.test"}},
		{ID: 4, Name: "D", Action: ActionDirect, Domains: []string{"bank.test"}, Lists: []string{"L"}, MITM: []string{"bank.test"}},
		{ID: 5, Name: "E", Action: ActionDirect, Domains: []string{"bank.test"}, Lists: []string{"ads"}}}
	out, moved, err := c.MoveMITM("Rest")
	if err != nil || !slices.Equal(moved.Waiting, []string{"B", "C"}) {
		t.Fatalf("%v %+v %+v", err, moved, out.Policies)
	}
	for _, p := range out.Policies {
		if p.MITMHeld != slices.Contains(moved.Waiting, p.Name) {
			t.Errorf("%+v", p)
		}
	}
}

// The content rules go to the policies that open a site they may be for, and
// none is lost.
func TestMoveContent(t *testing.T) {
	rule := func(name string, sites ...string) ContentRule {
		return ContentRule{Name: name, Direction: ContentDownload, Where: ContentBody, Pattern: "x", Action: ContentRecord, Sites: sites}
	}
	names := func(p Policy) string {
		var out []string
		for _, r := range p.Content {
			out = append(out, r.Name)
		}
		return strings.Join(out, " ")
	}
	c := Default()
	add := func(name string, domains, lines []string, content ...ContentRule) {
		c.Policies = append(c.Policies, Policy{ID: len(c.Policies) + 1, Name: name, Action: ActionDirect, Domains: domains, MITM: lines, Content: content})
	}
	add("shop", []string{"shop.test"}, []string{"www.shop.test", "!bank.test"}, rule("own"))
	add("star", []string{"a.test"}, []string{"*"}, rule("all"))
	add("none", []string{"b.test"}, nil)
	add("only", []string{"b.test"}, []string{"!shop.test", "drop:*;text:x"})
	c.Policies[1].MITMHeld = true
	c.MITM.Rules = []ContentRule{rule("all"), rule("shop", "shop.test/cart"), rule("below", "a.www.shop.test"), rule("but", "!shop.test"), rule("path", "*/api"), rule("film", "film.test"), rule("off", "bank.test")}
	c.MITM.Rules[1].Disabled = true
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out, moved, err := c.MoveMITM("Rest")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"all shop below but path own", "shop below but path film off all", "", "all but path"} {
		if got := names(out.Policies[i]); got != want {
			t.Errorf("%s: %q, want %q", out.Policies[i].Name, got, want)
		}
	}
	if len(out.Policies) != 4 || moved.Added != "" || !slices.Equal(moved.Policies, []string{"shop", "star", "only"}) || !slices.Equal(moved.Waiting, []string{"star"}) || len(out.MITM.Rules) != 0 || len(c.MITM.Rules) != 7 {
		t.Errorf("%+v %+v", moved, out)
	}
	// One for a site that nothing opens waits for it, in a policy of its own
	// or the one that is there.
	c.Policies = c.Policies[:1]
	for want := range 2 {
		if out, moved, err = c.MoveMITM("Rest"); err != nil || len(out.Policies) != 2 || names(out.Policies[1]) != "film off" || (moved.Added == "Rest") != (want == 0) || slices.Contains(moved.Policies, "Rest") != (want == 1) {
			t.Fatalf("%v %+v %+v", err, moved, out.Policies)
		}
		rules := c.MITM.Rules
		c = out
		c.MITM.Rules, c.Policies[1].Content = rules, nil
	}
	// Moved twice, as by two devices that share their policies.
	out, _, _ = c.MoveMITM("Rest")
	out.MITM.Rules = c.MITM.Rules
	if again, moved, err := out.MoveMITM("Rest"); err != nil || len(moved.Policies) != 0 || names(again.Policies[0]) != names(out.Policies[0]) {
		t.Errorf("%v %+v", err, moved)
	}
	// A site for it comes to the same policy.
	out.MITM.Domains = []string{"film.test"}
	if again, moved, err := out.MoveMITM("Rest"); err != nil || moved.Added != "" || len(again.Policies) != 2 || !slices.Equal(again.Policies[1].MITM, []string{"film.test"}) {
		t.Errorf("%v %+v", err, moved)
	}
	// But not where it would come before one that has lines.
	c = Default()
	add("rules", nil, nil, rule("film", "film.test"))
	add("lines", nil, []string{"own.test"})
	c.Policies[0].Enabled, c.Policies[1].Enabled = true, true
	c.MITM.Domains = []string{"film.test"}
	if out, moved, err := c.MoveMITM("Rest"); err != nil || moved.Added != "" || len(out.Policies[0].MITM) != 0 || !slices.Equal(out.Policies[1].MITM, []string{"film.test", "own.test"}) {
		t.Errorf("%v %+v %+v", err, moved, out.Policies)
	}
	// Two of one name are told apart, and too many rules are said.
	c = Default()
	add("V", []string{"shop.test"}, []string{"shop.test"})
	add("V", []string{"shop.test"}, []string{"shop.test"})
	c.Policies[1].MITMHeld = true
	c.MITM.Rules = []ContentRule{rule("r")}
	if _, moved, err = c.MoveMITM("V"); err != nil || len(moved.Policies) != 2 || len(moved.Waiting) != 1 {
		t.Errorf("%v %+v", err, moved)
	}
	for i := range MaxContentRules {
		c.Policies[1].Content = append(c.Policies[1].Content, rule(strings.Repeat("x", i+1)))
	}
	if _, _, err = c.MoveMITM("V"); err == nil || !strings.Contains(err.Error(), "delete some first") {
		t.Errorf("%v", err)
	}
	// With the sites, to where those go.
	c = Default()
	add("shop", []string{"shop.test"}, nil)
	c.MITM.Domains, c.MITM.Rules = []string{"shop.test", "film.test"}, []ContentRule{rule("shop", "shop.test"), rule("film", "film.test")}
	if out, moved, err = c.MoveMITM("Rest"); err != nil || names(out.Policies[0]) != "shop" || names(out.Policies[1]) != "shop film" || len(moved.Policies) != 1 {
		t.Errorf("%v %+v %+v", err, moved, out.Policies)
	}
}
