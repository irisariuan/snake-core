package decide

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A policy that takes nothing and whose list says nothing does not stand in
// front of one that has some.
func TestRestNeedsLines(t *testing.T) {
	c := config.Default()
	c.MITMLists = []config.MITMList{{Name: "Empty", Lines: []string{"# later"}}, {Name: "Full", Lines: []string{"a.example"}}}
	c.Policies = []config.Policy{{ID: 1, Name: "A", Enabled: true, Action: config.ActionDirect, MITMLists: []string{"Empty"}},
		{ID: 2, Name: "B", Enabled: true, Action: config.ActionDirect, MITMLists: []string{"Full"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := New(c, nil).Rest(""); got != 2 {
		t.Errorf("policy %d", got)
	}
	// Lines that wait do not count, those agreed to before them do.
	c.Policies[0].MITMLists, c.Policies[0].MITMHeld = []string{"Full"}, true
	if got := New(c, nil).Rest(""); got != 2 {
		t.Errorf("held: policy %d", got)
	}
	c.Policies[0].MITMAgreed = &config.MITMAgreed{Lines: []string{"b.example"}}
	if got := New(c, nil).Rest(""); got != 1 {
		t.Errorf("agreed to before: policy %d", got)
	}
}
