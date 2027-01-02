package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func TestUseList(t *testing.T) {
	slack := `if app("Slack") {`
	c := inHiss(Policy{Lists: []string{"gone"}, Domains: []string{"@rules 2.2", "a.example", slack, `use list "one"`, `use list "two"`, "}", `use list "three"`, `use list "empty"`, "@place mitm {", "** -> fake(\"\")", "}"}},
		RuleList{Name: "one", Domains: []string{"b.example"}},
		RuleList{Name: "two", Domains: []string{"c.example"}},
		RuleList{Name: "three", Domains: []string{"d.example"}},
		RuleList{Name: "empty"})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.Policies[0]
	if !slices.Equal(p.Lists, []string{"one", "two", "three", "empty"}) {
		t.Error(p.Lists)
	}
	texts, err := c.HissTexts(p)
	if err != nil || len(texts.All) != 3 || !slices.Equal(texts.Lists[1], []string{"one", "two"}) || !slices.Equal(texts.Lists[2], []string{"three", "empty"}) {
		t.Fatal(texts, err)
	}
	d, errs := texts.Compile(nil, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for site, want := range map[string]bool{"a.example": true, "b.example": false, "c.example": false, "d.example": true} {
		if got := ruleset.Match(1, []*ruleset.Rules{d}, ruleset.Flow{Names: []string{site}, Facts: func(string, map[string]*hiss.Node) (hiss.Value, bool) { return hiss.Yes(false), true }}); (got.What == ruleset.Route) != want {
			t.Error(site, got)
		}
	}
	// What was agreed to has the names too, as "**" is for the sites of the lists.
	a, ok := c.Agree(p)
	if !ok || len(a.Texts) != 3 || len(a.Lists) != 3 {
		t.Fatal(a, ok)
	}
	if _, err := a.set(); err != nil {
		t.Error(err)
	}
	p.MITMHeld, p.MITMAgreed = true, &a
	if p.agreed() == nil {
		t.Error("what was agreed to is lost")
	}
	// Only the MITM rules, where they name no others.
	c.Policies[0].Domains[9] = "a.example -> fake(\"\")"
	if a, ok = c.Agree(c.Policies[0]); !ok || len(a.Texts) != 1 || a.Lists != nil {
		t.Error(a)
	}
	p.MITMAgreed = &a
	if p.agreed() == nil {
		t.Error("what was agreed to is lost")
	}

	c.Policies[0].Domains[3] = `use list "four"`
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `"four"`) {
		t.Error(err)
	}
	// What an app sends beside the text counts neither before it is checked.
	var sent Policy
	if err := json.Unmarshal([]byte(`{"domains":["@rules 2.2","use list \"M\""],"lists":["N"]}`), &sent); err != nil || !slices.Equal(sent.Lists, []string{"M"}) {
		t.Error(sent, err)
	}
	// An app from before does not know the names that go with the texts.
	old := inHiss(Policy{Lists: []string{"one"}, Domains: []string{"@rules 2.1", "a.example", "@place mitm {", "* -> record", "}"}}, c.RuleLists[0])
	if a, ok := old.Agree(old.Policies[0]); !ok || len(a.Texts) != 2 || a.Lists != nil {
		t.Error(a)
	}
	if err := CheckList(RuleList{Domains: []string{"@rules 2.2", `use list "a"`}}); err == nil {
		t.Error("a list in a list")
	}
	if err := CheckList(RuleList{Domains: []string{"@rules 2.2", "a.example"}}); err != nil {
		t.Error(err)
	}
}

func TestRenameLists(t *testing.T) {
	p := Policy{Lists: []string{"a", "b"}, Domains: []string{"@rules 2.2", `use list "a" # a`, "if port == 443 {", `use list "b"`, "}"}}
	was := slices.Clone(p.Domains)
	q := p
	q.RenameLists(map[string]string{"a": "b", "b": `the "a"`, "c": "d"})
	if !slices.Equal(q.Lists, []string{"b", `the "a"`}) {
		t.Error(q.Lists)
	}
	if got, _ := UsedLists(q.Domains); !slices.Equal(got, q.Lists) || q.Domains[1] != `use list "b" # a` || !slices.Equal(p.Domains, was) || p.Lists[0] != "a" {
		t.Error(q.Domains, p)
	}
	// Before version 2.2 the words say something else.
	if got := RenameInRules([]string{"@rules 2.1", `use list "a"`}, map[string]string{"a": "b"}); got[1] != `use list "a"` {
		t.Error(got)
	}
	for head, want := range map[string]bool{"@rules 2": false, "@rules 2.1": false, "\ufeff\n@rules 2.2": true, "@rules 3": true, "a.example": false} {
		if IsNewer22(head) != want {
			t.Error(head)
		}
	}
}
