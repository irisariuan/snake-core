package rules

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A phone counts the rules before it takes settings. A policy in Hiss that came
// through iCloud has a MITM tab that waits, and nothing agreed to before.
func TestCheckSizeOfWaitingTab(t *testing.T) {
	defer func(was int) { phoneMax = was }(phoneMax)
	phoneMax = PhoneMax
	hiss, one := []string{"@rules 2", "a.example"}, []string{"b.example"}
	for name, p := range map[string]config.Policy{
		"rules and tab": {Domains: hiss, MITM: hiss},
		"tab":           {MITM: hiss},
		"rules":         {Domains: hiss, MITMAuto: true},
		"version 1":     {Domains: one, MITM: one},
	} {
		p.ID, p.Name, p.UID, p.Exit, p.MITMHeld = 1, "P", "u", "direct", true
		c := &config.Config{UseExits: true, Policies: []config.Policy{p}}
		for range 2 { // as it comes, and as it is saved
			if err := CheckSize(c); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if got := c.LinesInUse(c.Policies[0]); len(got) > 0 {
				t.Errorf("%s: it uses %q", name, got)
			}
			if err := c.Validate(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			c.Intercepts()
		}
	}
}
