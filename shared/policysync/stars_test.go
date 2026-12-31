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
	was := State{Base: doc("*"), Local: doc("*")}
	s := was.upgraded()
	for _, d := range []*Doc{s.Base, s.Local} {
		if l := d.Policies[0].texts("mitm"); !slices.Equal(l, []string{"**"}) {
			t.Error(l)
		}
	}
	if l := was.Base.Policies[0].texts("mitm"); l[0] != "*" {
		t.Error("what was given is changed")
	}
}
