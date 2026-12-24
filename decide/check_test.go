package decide

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Check compiles the rules that New leaves alone too: Prune does later.
func TestCheckTakesAllPolicies(t *testing.T) {
	defer func(f func(*config.Config, config.Policy) map[string]bool) { checkSteps = f }(checkSteps)
	var got []int
	checkSteps = func(_ *config.Config, p config.Policy) map[string]bool {
		got = append(got, p.ID)
		return nil
	}
	c := config.Default()
	c.Policies = []config.Policy{
		{ID: 1, Name: "on", Enabled: true, Domains: []string{"a.example"}},
		{ID: 2, Name: "off", Domains: []string{"b.example"}},
		{ID: 3, Name: "all", Enabled: true, AllTraffic: true, Domains: []string{"c.example"}},
	}
	Check(c, nil)
	if !slices.Equal(got, []int{2, 3}) {
		t.Errorf("beside New, compiled the rules of %v", got)
	}
}
