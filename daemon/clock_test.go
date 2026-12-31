package daemon

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// The clock goes on step by step, and after sleep waits until the device knows
// where it is.
func TestClockWatch(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(1e9+int64(s), 0) }
	w := clockWatch{from: at(0), last: at(0)}
	for _, x := range []struct {
		from, to int // looks every two seconds
		looking  bool
		first    int // the look that tells something; -1: none
		since    int // from when it tells
	}{
		{2, 2, false, 2, 0}, {4, 4, true, 4, 2}, // no sleep: it does not wait
		{1000, 1008, false, -1, 0}, {1010, 1010, false, 1010, 4}, {1012, 1012, false, 1012, 1010},
		{5000, 5058, true, -1, 0}, {5060, 5060, true, 5060, 1012},
		{5050, 5058, false, -1, 0}, {5062, 5062, false, 5062, 5060}, // it was corrected
		{4000, 4000, false, 4000, 5062}, {4002, 4002, false, 4002, 4000}, // it was put back
	} {
		got, since := -1, 0
		for now := x.from; now <= x.to && got < 0; now += 2 {
			if from, to, ok := w.look(at(now), x.looking); ok {
				if got, since = now, int(from.Unix()-1e9); !to.Equal(at(now)) {
					t.Error(to)
				}
			}
		}
		if got != x.first || since != x.since {
			t.Errorf("%+v: %d since %d", x, got, since)
		}
	}
}

// on time(...) turns policies on and off as a person does.
func TestClockTurnsPolicies(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "Clock", Enabled: true, Domains: []string{"@rules 2", `on time(22:00) -> turn_on("Work"), turn_off("Clock"), turn_off("Gone")`, `on time(23:00) -> turn_off("Work")`}},
		{ID: 2, Name: "Work", Domains: []string{"work.example"}},
		{ID: 3, Name: "Off", Domains: []string{"@rules 2", `on time(22:00) -> turn_off("Work")`}},
	}
	cfg.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}}
	for i := range cfg.Policies {
		cfg.Policies[i].Tunnels = []string{"t"}
	}
	d, _ := controlDaemon(t, cfg)
	d.eng.Set(decide.New(cfg, nil), nil)
	zone := time.FixedZone("x", 3600)
	d.SetZone(zone)
	if _, o := d.eng.Now().Zone(); o != 3600 {
		t.Error("not its zone")
	}
	if some, _ := d.eng.Timed(); !some {
		t.Fatal("no rule has a time")
	}
	day := time.Date(2026, 3, 5, 0, 0, 0, 0, zone)
	turn := func(from, to time.Duration) {
		t.Helper()
		turns, profile := d.eng.Clock(day.Add(from), day.Add(to))
		if err := d.turnPolicies(turns, profile); err != nil {
			t.Fatal(err)
		}
	}
	on := func() (out []int) {
		for _, p := range d.Config().Policies {
			if p.Enabled {
				out = append(out, p.ID)
			}
		}
		return out
	}
	if turn(21*time.Hour, 22*time.Hour-1); !slices.Equal(on(), []int{1}) {
		t.Error("too early", on())
	}
	if turn(22*time.Hour-1, 22*time.Hour); !slices.Equal(on(), []int{2}) {
		t.Error(on())
	}
	if some, _ := d.eng.Timed(); some {
		t.Error("a policy that is off has no times")
	}
}

// They go to the profile that ran, also when another one does by now.
func TestClockKeepsProfile(t *testing.T) {
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}}
	for id := range 3 {
		cfg.Policies = append(cfg.Policies, config.Policy{ID: id + 1, Name: string(rune('a' + id)), Domains: []string{"a.example"}, Tunnels: []string{"t"}})
	}
	cfg.Profiles = []config.Profile{{ID: 1, Name: "x", Policies: []int{1}}, {ID: 2, Name: "y", Policies: []int{1}}}
	cfg.DefaultProfile, cfg.ProfileSwitches = 2, true
	d, _ := controlDaemon(t, cfg)
	if err := d.turnPolicies([]decide.Turn{{ID: 1}, {ID: 2, On: true}, {ID: 9, On: true}}, 1); err != nil {
		t.Fatal(err)
	}
	if c := d.Config(); !slices.Equal(c.Profiles[0].Policies, []int{2}) || !slices.Equal(c.Profiles[1].Policies, []int{1}) {
		t.Errorf("%+v", c.Profiles)
	}
	var w clockWatch
	w.wait([]decide.Turn{{ID: 1}, {ID: 2, On: true}}, 1)
	if w.wait([]decide.Turn{{ID: 1, On: true}}, 1); !slices.Equal(w.turns, []decide.Turn{{ID: 2, On: true}, {ID: 1, On: true}}) {
		t.Error(w.turns)
	}
	if w.wait([]decide.Turn{{ID: 3, On: true}}, 2); len(w.turns) != 1 || w.profile != 2 {
		t.Error(w.turns)
	}
}

// Trying a site while nothing is routed goes by the zone too.
func TestOfflineZone(t *testing.T) {
	z := time.FixedZone("x", 11*3600)
	now := time.Now()
	if h := now.In(z).Hour(); h == now.Hour() || h != now.Add(time.Minute).In(z).Hour() {
		t.Skip("not now")
	}
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "a", Enabled: true, Action: config.ActionBlock, Domains: []string{"@rules 2",
		fmt.Sprintf("a.example and time in %02d:00..%02d:59", now.In(z).Hour(), now.In(z).Hour())}}}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	o, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{false, true} {
		if v, _ := o.Test(config.App{}, "a.example", netip.Addr{}); (v.Action == config.ActionBlock) != want {
			t.Errorf("%v: %+v", want, v)
		}
		o.SetZone(z)
	}
}
