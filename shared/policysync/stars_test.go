package policysync

import (
	"slices"
	"testing"
)

func TestStarsInDocuments(t *testing.T) {
	text := func(format string) []byte {
		return []byte(`{"format":` + format + `,"id":"d","count":1,"profiles":[],"folders":[],"lists":[],"exits":[],"global":{},"tunnels":{},"routers":{},
			"policies":[{"uid":"u","name":"P","mitm":["*","drop:**/x","a.test"]}],"mitm_lists":[{"name":"L","lines":["*"]}]}`)
	}
	old, err := Read(text("9"))
	if err != nil {
		t.Fatal(err)
	}
	if l := old.Policies[0].texts("mitm"); !slices.Equal(l, []string{"**", "drop:*/x", "a.test"}) || !slices.Equal(old.MITMLists[0].texts("lines"), []string{"**"}) {
		t.Error(old.Policies, old.MITMLists)
	}
	if old.settle(); old.Format != Format {
		t.Error("an older app could read it, and does not")
	}
	now, err := Read(text("10"))
	if err != nil {
		t.Fatal(err)
	}
	if l := now.Policies[0].texts("mitm"); !slices.Equal(l, []string{"*", "drop:**/x", "a.test"}) {
		t.Error(l)
	}
	if now.settle(); now.Format != starsFormat {
		t.Error("an older app would open more sites")
	}
}

func TestStarsInState(t *testing.T) {
	doc := func(lines ...any) *Doc { return &Doc{Format: Format, Policies: []Fields{{"uid": "u", "mitm": lines}}} }
	was := State{Base: doc("*"), Local: doc("*"), Held: map[string]Held{"u": {doc("*").Policies[0], doc("*").Policies[0], false}, "new": {doc("*").Policies[0], doc("*").Policies[0], true}}}
	s := was.upgraded()
	for _, d := range []*Doc{s.Base, s.Local, {Policies: []Fields{s.Held["u"].Doc}}, {Policies: []Fields{s.Held["u"].Local}}} {
		if l := d.Policies[0].texts("mitm"); !slices.Equal(l, []string{"**"}) {
			t.Error(l)
		}
	}
	if l := s.Held["new"].Doc.texts("mitm"); l[0] != "*" || !s.Held["u"].Stars {
		t.Error(s.Held)
	}
	if l := was.Base.Policies[0].texts("mitm"); l[0] != "*" {
		t.Error("what was given is changed")
	}
}

// A document with rules in version 2.1 is not for an app from before.
func TestOneTextFormat(t *testing.T) {
	for first, format := range map[string]int{"a.example": Format, "@rules 2": Format, "@rules 2.1": oneTextFormat, "@rules 2.2": namedListsFormat, "@rules 3": namedListsFormat} {
		for _, d := range []*Doc{
			{Policies: []Fields{{"uid": "u", "domains": []any{"\ufeff", "", first, "b.example"}}}},
			{Lists: []Fields{{"name": "L", "domains": []any{first}}}},
		} {
			if d.settle(); d.Format != format {
				t.Errorf("%q: format %d", first, d.Format)
			}
		}
	}
	keys := Keys{NewKey()}
	d, _ := Read([]byte(`{"format":11,"id":"d","count":1,"policies":[],"profiles":[],"folders":[],"lists":[{"name":"L","domains":["@rules 2.1"]}],"exits":[],"global":{},"tunnels":{},"routers":{}}`))
	sealed, err := keys.SealDoc(d, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := keys.OpenDoc(sealed); err != nil || got.Format != oneTextFormat {
		t.Error(got, err)
	}
}

// The text of a policy names its lists from version 2.2 on.
func TestNamedLists(t *testing.T) {
	doc := func(text ...any) *Doc {
		return &Doc{Policies: []Fields{{"uid": "u", "name": "P", "domains": append([]any{"@rules 2.2"}, text...), "lists": []any{"a"}}},
			Lists: []Fields{{"name": "a", "domains": []any{"a.example"}}, {"name": "b", "domains": []any{"b.example"}}}}
	}
	d := doc(`use list "a"`, "c.example")
	if !d.rename(lists, "a", "x") || !slices.Equal(d.Policies[0].texts("domains"), []string{"@rules 2.2", `use list "x"`, "c.example"}) || d.Policies[0].texts("lists")[0] != "x" {
		t.Error(d.Policies)
	}
	if got := d.renamed(lists, doc(`use list "a"`, "c.example")); got["a"] != "x" {
		t.Error(got)
	}
}
