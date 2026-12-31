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
