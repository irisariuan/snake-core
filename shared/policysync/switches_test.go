package policysync

import (
	"fmt"
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestSwitchesThere(t *testing.T) {
	c := settings()
	for i := 1; i <= 4; i++ {
		c.Policies = append(c.Policies, config.Policy{ID: i, UID: fmt.Sprint("p", i), Name: fmt.Sprint("P", i), Enabled: true, Exit: "block", Domains: []string{fmt.Sprintf("p%d.example", i)}})
	}
	c.Policies[1].Folder = "F"
	c.Folders = []config.Folder{{Name: "F"}}
	c.Profiles = []config.Profile{{ID: 1, UID: "f1", Name: "Home", Policies: []int{1, 2, 3, 4}}, {ID: 2, UID: "f2", Name: "Mine", Policies: []int{1}, OnlyHere: true}}
	r := roundOf(t, c, State{}, nil)
	// They switch two off and the folder, in one profile too.
	there := r.Done.Base
	for _, f := range there.Policies {
		u := f.text("uid")
		f["enabled"] = u != "p1" && u != "p3"
	}
	there.Folders[0]["off"] = true
	there.Profiles[0]["policies"] = []any{"p2", "p3"}
	now := r.Config
	now.Policies[2].OnlyHere = true // what is only here has its own switches
	now.Policies = append(now.Policies, config.Policy{ID: 9, Name: "New", Enabled: true, Exit: "block"})
	now.Profiles[0].Policies = append(now.Profiles[0].Policies, 9)

	out, changes := SwitchesThere(now, State{Base: there, Local: r.Done.Local})
	var got []string
	for _, x := range changes {
		got = append(got, fmt.Sprintf("%s %s %v %v", x.Name, x.Profile, x.Folder, x.On))
	}
	if want := []string{"F  true false", "P1  false false", "P1 Home false false", "P4 Home false false"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if on := out.Profiles[0].Policies; !slices.Equal(on, []int{2, 3, 9}) {
		t.Error(on)
	}
	if on := out.Profiles[1].Policies; !slices.Equal(on, []int{1}) {
		t.Error("a profile kept here:", on)
	}
	if _, more := SwitchesThere(out, State{Base: there, Local: r.Done.Local}); len(more) != 0 {
		t.Error("still:", more)
	}
	if _, none := SwitchesThere(now, State{}); none != nil {
		t.Error("nothing is known:", none)
	}
}
