package daemon

import (
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Settings with a rule that an older Snake took can still be changed, and a new
// mistake is not taken.
func TestCheckKeepsRefusedRules(t *testing.T) {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: []string{"@rules 2", "a.example -> dorp"}}}
	path := filepath.Join(t.TempDir(), "config.json")
	if check(c, path, nil, t.Logf) == nil {
		t.Error("a new mistake is taken")
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	c, err := load(path, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	c.Policies[0].Enabled = false
	if err := check(c, path, nil, t.Logf); err != nil {
		t.Error(err)
	}
	c.Policies[0].Domains = append(c.Policies[0].Domains, "b.example -> dorp")
	if check(c, path, nil, t.Logf) == nil {
		t.Error("another mistake is taken")
	}
}
