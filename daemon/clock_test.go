package daemon

import (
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
		{4000, 4000, false, 4000, 5060}, {4002, 4002, false, 4002, 4000}, // it was put back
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
		for _, x := range d.eng.Clock(day.Add(from), day.Add(to)) {
			if err := d.SetPolicy(x.ID, x.On); err != nil {
				t.Fatal(err)
			}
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
