package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
)

// Rules that contradict those of a list are refused when a person saves them, and taken
// when a sync puts them together.
func TestClashRefused(t *testing.T) {
	o, err := NewOffline(filepath.Join(t.TempDir(), "config.json"), NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	h := o.Handler()
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "Work", Enabled: true, Action: config.ActionDirect, Lists: []string{"l"}, Domains: []string{"@rules 2.1", "a.example -> redirect(x.example)"}}}
	c.RuleLists = []config.RuleList{{Name: "l", Domains: []string{"@rules 2.1", "a.example -> redirect(y.example)"}}}
	callAPI(t, h, "PUT", "/v1/config", c, 400, nil)
	stopped := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(filepath.Join(filepath.Dir(stopped), "stopped"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sw, err := NewSwitch(stopped, func() (platform.System, error) { return nil, errors.New("none") }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	callAPI(t, sw.Handler(), "PUT", "/v1/config", c, 400, nil)
	callAPI(t, sw.Handler(), "PUT", "/v1/config?synced=1", c, 200, nil)
	callAPI(t, h, "PUT", "/v1/config?synced=1", c, 200, nil)
	c.Policies[0].Name = "Other"
	callAPI(t, h, "PUT", "/v1/config", c, 200, nil) // it was so before
	var v struct{ Action, Rule, Against string }
	callAPI(t, h, "POST", "/v1/test", map[string]string{"name": "a.example"}, 200, &v)
	if v.Action != "block" || v.Against == "" {
		t.Errorf("%+v", v)
	}
}
