package policysync

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func hissText(lines ...string) []string { return append([]string{"@rules 2"}, lines...) }

// One device changes a policy to version 2 while another adds what only version 1
// can hold: neither gets a mix that the core refuses.
func TestVersionsDoNotMix(t *testing.T) {
	policy := func(more Fields) *Doc {
		d := &Doc{Policies: []Fields{{"uid": "p", "name": "P", "enabled": true, "domains": list([]string{"a.example"})}}}
		for k, v := range more {
			d.Policies[0].put(k, v)
		}
		return d
	}
	inHiss := Fields{"domains": list(hissText("a.example -> drop"))}
	for name, added := range map[string]Fields{
		"address": {"cidrs": list([]string{"203.0.113.0/24"})},
		"mitm":    {"mitm": list([]string{"a.example"})},
		"auto":    {"mitm_auto": true},
	} {
		for _, mineIsHiss := range []bool{true, false} {
			mine, theirs := policy(inHiss), policy(added)
			if !mineIsHiss {
				mine, theirs = theirs, mine
			}
			got := Merge{Base: policy(nil), Mine: mine, Theirs: theirs, NewID: func() string { return "new" }}.Do()
			if len(got.Doc.Policies) != 2 || len(got.Notices) != 1 || got.Notices[0].Kind != PolicyTwice {
				t.Fatalf("%s: %v %v", name, got.Doc.Policies, got.Notices)
			}
			used, other := got.Doc.Policies[0], got.Doc.Policies[1]
			for k := range unitsOf(theirs.Policies[0]) {
				if !same(used[k], theirs.Policies[0][k]) {
					t.Errorf("%s: %s is %v", name, k, used[k])
				}
			}
			for _, p := range []Fields{used, other} {
				if config.IsHiss(p.texts("domains")) && (p["cidrs"] != nil || p["mitm"] != nil || p["mitm_auto"] != nil) {
					t.Errorf("%s: a mix: %v", name, p)
				}
			}
			if other["enabled"] != false {
				t.Errorf("%s: the other version is on", name)
			}
		}
	}
	// What has nothing to do with the rules still joins.
	got := Merge{Base: policy(nil), Mine: policy(inHiss), Theirs: policy(Fields{"name": "Q"}), NewID: func() string { return "new" }}.Do()
	if p := got.Doc.Policies; len(p) != 1 || p[0].text("name") != "Q" || !config.IsHiss(p[0].texts("domains")) {
		t.Errorf("%v", p)
	}
}

// The rules that this device had added to a policy are kept when another device
// changes that one to version 2.
func TestRulesHereGoApart(t *testing.T) {
	c := settings()
	c.Policies = []config.Policy{{ID: 4, UID: "p", Name: "P", Enabled: true, Exit: directID, Domains: []string{"a.example"}}}
	r := roundOf(t, c, State{}, nil)
	c = clone(r.Config)
	c.Policies[0].Domains = []string{"a.example", "mine.example"}
	c.Policies[0].RulesHere = &config.RulesHere{Domains: []string{"mine.example"}}
	cloud := r.Doc.clone()
	cloud.Policies[0]["domains"] = list(hissText("", "a.example -> drop  # ads"))
	r = roundOf(t, c, r.Done, cloud)
	if err := r.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	p := r.Config.Policies
	if len(p) != 2 || p[0].ID != 4 || p[0].RulesHere != nil || !slices.Equal(p[0].Domains, hissText("", "a.example -> drop  # ads")) {
		t.Fatalf("%+v", p)
	}
	if q := p[1]; q.ID == 4 || q.UID == "p" || q.Enabled || !q.OnlyHere || !slices.Equal(q.Domains, []string{"mine.example"}) {
		t.Errorf("%+v", q)
	}
	if n := r.Notices; len(n) != 1 || n[0].Kind != RulesApart || n[0].Copy != p[1].Name {
		t.Errorf("%v", n)
	}
	if len(r.Doc.Policies) != 1 {
		t.Errorf("the others get it: %v", r.Doc.Policies)
	}
	// It stays so.
	if again := roundOf(t, r.Config, r.Done, r.Doc); len(again.Config.Policies) != 2 || len(again.Notices) != 0 {
		t.Errorf("%+v %v", again.Config.Policies, again.Notices)
	}
}

// A change of the exit alone joins with a change of the rules to version 2.
func TestExitJoinsNewVersion(t *testing.T) {
	doc := func(exit string, lines []string) *Doc {
		return &Doc{Format: 9, Exits: []Fields{}, Policies: []Fields{{"uid": "p", "name": "P", "enabled": true, "exit": exit, "domains": list(lines)}}}
	}
	v1, v2 := []string{"a.example"}, hissText("a.example")
	for range 2 {
		got := Merge{Base: doc(directID, v1), Mine: doc(blockID, v1), Theirs: doc(directID, v2), NewID: func() string { return "new" }}.Do()
		if p := got.Doc.Policies; len(p) != 1 || p[0].text("exit") != blockID || !config.IsHiss(p[0].texts("domains")) || len(got.Notices) != 0 {
			t.Fatalf("%v %v", p, got.Notices)
		}
	}
}

// Apps that are only on this device stay so when the rules become version 2.
func TestAppsHereWithNewVersion(t *testing.T) {
	c := settings()
	c.Policies = []config.Policy{{ID: 1, UID: "p", Name: "P", Enabled: true, Exit: directID, Apps: []string{"Notes"}, Domains: []string{"a.example"}}}
	r := roundOf(t, c, State{}, nil)
	c = clone(r.Config)
	here := []string{"[tag=x]:Safari", "[route=false;tag=y]:Chrome", "Mail"}
	c.Policies[0].Apps = append([]string{"Notes"}, here...)
	c.Policies[0].RulesHere = &config.RulesHere{Apps: here}
	cloud := r.Doc.clone()
	cloud.Policies[0]["domains"] = list(hissText("a.example"))
	r = roundOf(t, c, r.Done, cloud)
	p := r.Config.Policies[0]
	if !slices.Equal(p.Apps, []string{"Notes", "[tag=x]:Safari", "Mail"}) || !slices.Equal(p.RulesHere.Apps, []string{"[tag=x]:Safari", "Mail"}) {
		t.Errorf("%v %v", p.Apps, p.RulesHere)
	}
	r = roundOf(t, r.Config, r.Done, r.Doc)
	if a := r.Doc.Policies[0].texts("apps"); !slices.Equal(a, []string{"Notes"}) {
		t.Errorf("the others get %v", a)
	}
}

// A policy in version 1 keeps a list that another device changed to version 2.
func TestListsInTwoVersions(t *testing.T) {
	doc := func(policy, rules []string, more Fields) *Doc {
		d := &Doc{Policies: []Fields{{"uid": "p", "name": "P", "enabled": true, "domains": list(policy), "lists": list([]string{"L"})}}, Lists: []Fields{{"name": "L", "domains": list(rules)}}}
		for k, v := range more {
			d.Policies[0][k] = v
		}
		return d
	}
	v1 := []string{"a.example"}
	base := doc(v1, v1, nil)
	a, b := doc(hissText("a.example"), hissText("b.example"), nil), doc(v1, v1, Fields{"cidrs": list([]string{"203.0.113.0/24"})})
	for _, q := range [][2]*Doc{{a, b}, {b, a}} {
		got := Merge{Base: base, Mine: q[0], Theirs: q[1], NewID: func() string { return "new" }}.Do()
		lists := byKey(got.Doc.Lists, "name")
		if len(lists) != 2 || len(got.Doc.Policies) != 2 {
			t.Fatalf("%v %v", got.Doc.Lists, got.Doc.Policies)
		}
		for _, p := range got.Doc.Policies {
			if used := p.texts("lists"); len(used) != 1 || config.IsHiss(p.texts("domains")) != config.IsHiss(lists[used[0]].texts("domains")) {
				t.Errorf("%v uses %v", p, lists)
			}
		}
	}

	// The same for a policy that the other devices do not know.
	c := settings()
	c.RuleLists = []config.RuleList{{Name: "L", Domains: v1}}
	c.Policies = []config.Policy{{ID: 1, UID: "p", Name: "P", OnlyHere: true, Exit: directID, Domains: v1, Lists: []string{"L"}}}
	r := roundOf(t, c, State{}, nil)
	cloud := r.Doc.clone()
	cloud.Lists[0]["domains"] = list(hissText("b.example"))
	r = roundOf(t, r.Config, r.Done, cloud)
	if l := r.Config.RuleLists; len(l) != 2 || !l[1].OnlyHere || !slices.Equal(l[1].Domains, v1) || r.Config.Policies[0].Lists[0] != l[1].Name || len(r.Notices) != 1 {
		t.Errorf("%+v %v", l, r.Notices)
	}
	if r = roundOf(t, r.Config, r.Done, r.Doc); len(r.Config.RuleLists) != 2 || len(r.Doc.Lists) != 1 || len(r.Notices) != 0 {
		t.Errorf("%+v %v", r.Config.RuleLists, r.Notices)
	}
}

// A policy that one device sends out directly keeps the MITM tab of its version.
func TestDirectKeepsMITMWithItsVersion(t *testing.T) {
	doc := func(exit string, lines []string, mitm ...string) *Doc {
		p := Fields{"uid": "p", "name": "P", "enabled": true, "exit": exit, "domains": list(lines)}
		p.put("mitm", list(mitm))
		return &Doc{Policies: []Fields{p}}
	}
	v1, v2, line := []string{"a.example"}, hissText("a.example"), "drop:a.example/ads"
	for _, q := range [][3]*Doc{
		{doc(blockID, v2), doc(blockID, v1, line), doc(directID, v2)},
		{doc(blockID, v1, line), doc(blockID, v2), doc(directID, v1, line)},
	} {
		for _, o := range [][2]*Doc{{q[1], q[2]}, {q[2], q[1]}} {
			got := Merge{Base: q[0], Mine: o[0], Theirs: o[1], NewID: func() string { return "new" }}.Do()
			if len(got.Doc.Policies) != 2 {
				t.Fatal(got.Doc.Policies)
			}
			for _, p := range got.Doc.Policies {
				if config.IsHiss(p.texts("domains")) == (len(p.texts("mitm")) > 0) {
					t.Errorf("%v", p)
				}
			}
		}
	}
}

// A change to version 2 can move the apps into the rules. An app that is only
// here would then limit them all to itself.
func TestAppHereDoesNotLimitMovedOnes(t *testing.T) {
	c := settings()
	c.Policies = []config.Policy{{ID: 1, UID: "p", Name: "P", Enabled: true, Exit: directID, Apps: []string{"[tag=web]:/Web"}, Domains: []string{"app[tag=web]:a.example"}}}
	r := roundOf(t, c, State{}, nil)
	c = clone(r.Config)
	c.Policies[0].Apps = append(c.Policies[0].Apps, "/Other")
	c.Policies[0].RulesHere = &config.RulesHere{Apps: []string{"/Other"}}
	cloud := r.Doc.clone()
	cloud.Policies[0]["domains"] = list(hissText("app('/Web') and a.example"))
	delete(cloud.Policies[0], "apps")
	for range 2 {
		r = roundOf(t, c, r.Done, cloud)
		p := r.Config.Policies
		if len(p) != 2 || len(p[0].Apps) != 0 || p[0].RulesHere != nil || !slices.Equal(p[1].Apps, []string{"/Other"}) || p[1].Enabled || !p[1].OnlyHere {
			t.Fatalf("%+v", p)
		}
		c, cloud = r.Config, r.Doc
	}
	if len(r.Notices) != 0 {
		t.Error(r.Notices)
	}
}

// A policy without other rules has only its MITM tab in version 2. Rules in version
// 1 that another device adds do not join it.
func TestTabInHissDoesNotMix(t *testing.T) {
	policy := func(key string, lines ...string) *Doc {
		return &Doc{Policies: []Fields{{"uid": "p", "name": "P", "enabled": true, key: list(lines)}}}
	}
	base, tab, rules := policy("mitm", "a.example"), policy("mitm", hissText("a.example")...), policy("domains", "b.example")
	for _, d := range [][2]*Doc{{tab, rules}, {rules, tab}} {
		got := Merge{Base: base, Mine: d[0], Theirs: d[1], NewID: func() string { return "new" }}.Do()
		if len(got.Doc.Policies) != 2 {
			t.Fatal(got.Doc.Policies)
		}
		for _, p := range got.Doc.Policies {
			if config.IsHiss(p.texts("mitm")) == (p["domains"] != nil) {
				t.Errorf("a mix: %v", p)
			}
		}
	}
}
