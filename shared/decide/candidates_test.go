package decide

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

func TestCandidates(t *testing.T) {
	c := config.Default()
	c.Network = &config.Network{Groups: []config.DeviceGroup{{Name: "Kids", Devices: []string{"aa:aa:aa:aa:aa:01"}}}}
	c.Policies = []config.Policy{
		{ID: 3, Name: "sites", Enabled: true, Domains: []string{"example.com", "drop:ads.example"}, ExcludeApps: []string{"device:192.168.1.9"}},
		{ID: 1, Name: "off", Domains: []string{"example.com"}},
		{ID: 2, Name: "kids", Enabled: true, Apps: []string{"group:Kids"}},
		{ID: 4, Name: "own", Enabled: true, Domains: []string{"never.example"}},
	}
	own := ruleset.Compile("", []string{"own.example"}, nil, nil, nil)
	e := NewCompiled(c, nil, func(id int) *ruleset.Rules {
		if id == 4 {
			return own
		}
		return nil
	})
	d := config.NewDevices(c.Network)
	for _, tt := range []struct {
		addr, hw, name string
		ids            []int
		want           int
		what           ruleset.Found
	}{
		{"192.168.1.2", "aa:aa:aa:aa:aa:01", "example.com", []int{3, 2, 4}, 3, ruleset.Route},
		{"192.168.1.2", "aa:aa:aa:aa:aa:01", "ads.example", []int{3, 2, 4}, 3, ruleset.Drop},
		{"192.168.1.2", "aa:aa:aa:aa:aa:01", "own.example", []int{3, 2, 4}, 2, ruleset.Route},
		{"192.168.1.3", "", "own.example", []int{3, 4}, 4, ruleset.Route},
		{"192.168.1.3", "", "never.example", []int{3, 4}, 0, ruleset.None},
		{"192.168.1.9", "", "example.com", []int{4}, 0, ruleset.None},
	} {
		f := Flow{App: d.App(netip.MustParseAddr(tt.addr), tt.hw), Names: []string{tt.name}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 80}
		var ids []int
		got, what := 0, ruleset.None
		for _, x := range e.Candidates(f.App, "") {
			ids = append(ids, x.ID)
			if a := x.Takes(f); got == 0 && a.What != ruleset.None {
				got, what = x.ID, a.What
			}
		}
		if got != tt.want || what != tt.what || len(ids) != len(tt.ids) {
			t.Errorf("%s %s: policy %d (%v) of %v, want %d (%v) of %v", tt.addr, tt.name, got, what, ids, tt.want, tt.what, tt.ids)
			continue
		}
		for i := range ids {
			if ids[i] != tt.ids[i] {
				t.Errorf("%s: %v, want %v", tt.addr, ids, tt.ids)
			}
		}
		if v := e.Decide(f); v.Policy != got {
			t.Errorf("%s %s: Decide says %d", tt.addr, tt.name, v.Policy)
		}
	}
}
