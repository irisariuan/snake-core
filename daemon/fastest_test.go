package daemon

import (
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func TestFastestTunnel(t *testing.T) {
	cfg := healthConfig()
	all := []string{"a", "b", "c"}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "fast", Enabled: true, Tunnels: all, Selection: config.SelectLatency, AllTraffic: true},
		{ID: 2, Name: "order", Enabled: true, Tunnels: all, AllTraffic: true},
		{ID: 3, Name: "fast, jp", Enabled: true, Tunnels: all, Selection: config.SelectLatency, Country: "JP", AllTraffic: true},
	}
	d, _ := controlDaemon(t, cfg)
	d.health = map[string]healthOf{}
	for _, id := range all {
		d.tunnels[id] = &exitTunnel{}
	}
	now := time.Now()
	set := func(id string, ms float64, country string, fails int) {
		d.health[id] = healthOf{d.tunnels[id], TunnelHealth{Checked: now, RTTMs: ms, Country: country, fails: fails, Down: fails >= healthFails}}
	}
	step := func(when string, after time.Duration, want map[int]string) {
		t.Helper()
		now = now.Add(after)
		d.mu.Lock()
		defer d.mu.Unlock()
		if got := d.picksLocked(now); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	step("nothing measured", 0, map[int]string{})
	set("a", 80, "US", 0)
	set("b", 50, "JP", 0)
	step("one still to be measured", 0, map[int]string{})
	set("c", 30, "DE", 0)
	step("measured", 0, map[int]string{1: "c", 3: "b"})
	set("a", 10, "US", 0)
	step("another faster, too soon", time.Minute, map[int]string{1: "c", 3: "b"})
	set("a", 25, "US", 0)
	step("later, but hardly faster", time.Hour, map[int]string{1: "c", 3: "b"})
	set("a", 20, "US", 0)
	step("clearly faster", 0, map[int]string{1: "a", 3: "b"})
	set("c", 5, "DE", 0)
	step("held again", time.Minute, map[int]string{1: "a", 3: "b"})
	set("a", 20, "US", 1)
	step("one miss", time.Hour, map[int]string{1: "a", 3: "b"})
	set("a", 20, "US", 3)
	set("b", 50, "JP", 3)
	step("down", 0, map[int]string{1: "c", 3: "b"}) // 3 has none left: its choice stands
	set("a", 2, "US", 0)
	step("back, and faster than what was left", time.Second, map[int]string{1: "a", 3: "b"})
	set("c", 1, "DE", 0)
	step("held again after that", time.Second, map[int]string{1: "a", 3: "b"})
	set("a", 20, "US", 0)
	d.health["a"] = healthOf{d.tunnels["a"], TunnelHealth{Checked: now, fails: healthFails}}
	step("started anew and never answered", time.Second, map[int]string{1: "c", 3: "b"})
	set("a", 20, "US", 3)
	set("b", 0, "", 0)
	step("not measurable", time.Hour, map[int]string{1: "c", 3: "b"})
	set("c", 5, "DE", 3)
	set("b", 50, "JP", 3)
	step("all down", time.Second, map[int]string{1: "c", 3: "b"})

	d.mu.Lock()
	d.recheckLocked(true)
	left := len(d.picks)
	d.mu.Unlock()
	if left != 0 {
		t.Error("another network, the same choice")
	}
}

// The policy goes by it, and says so.
func TestFastestTunnelIsUsed(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "fast", Enabled: true, Tunnels: []string{"a", "b"}, Selection: config.SelectLatency, AllTraffic: true}}
	d, _ := controlDaemon(t, cfg)
	slow, fast := newExit(t, func() string { return "" }), newExit(t, func() string { return "" })
	slow.late = 60 * time.Millisecond
	d.tunnels["a"], d.tunnels["b"] = slow, fast
	d.eng.Set(decide.New(cfg, nil), map[string]engine.Tunnel{"a": slow, "b": fast})
	d.checkDue(t.Context())
	if got := ways(d, "", nil)[1]; got != "Connected to tunnel “b”" {
		t.Errorf("way: %q", got)
	}
	c, err := d.eng.DialOwn(t.Context(), netip.AddrPort{}, "203.0.113.7", 443)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if n := fast.dialed[len(fast.dialed)-1]; n != "tcp 203.0.113.7:443" {
		t.Errorf("went elsewhere: %v %v", slow.dialed, fast.dialed)
	}
}

// One that is not used is measured as well, while others are used.
func TestFastestTunnelCompares(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "fast", Enabled: true, Tunnels: []string{"a", "b"}, Selection: config.SelectLatency, AllTraffic: true}}
	n := healthNeeds(cfg, "")["b"]
	if !n.compare {
		t.Fatal("not compared")
	}
	now := time.Now()
	h := TunnelHealth{OK: true, answered: true, Checked: now.Add(-healthCompare)}
	if probe, _ := h.due(n, engine.Use{Any: now}, now); !probe {
		t.Error("not measured while others are used")
	}
	if probe, _ := h.due(n, engine.Use{Any: now.Add(-time.Hour)}, now); probe {
		t.Error("measured while nothing is used")
	}
	if probe, _ := h.due(healthNeed{}, engine.Use{Any: now}, now); probe {
		t.Error("measured though nobody compares")
	}
}

// A changed policy has a say at once, not at the next check.
func TestFastestTunnelFollowsSettings(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "fast", Enabled: true, Tunnels: []string{"a", "b"}, Selection: config.SelectLatency, AllTraffic: true}}
	d, _ := controlDaemon(t, cfg)
	d.picks = map[int]pick{1: {id: "b"}}
	next := *cfg
	d.applying.Lock()
	defer d.applying.Unlock()
	d.swapConfig(&next)
	if d.picks[1].id != "b" {
		t.Error("another setting undid the choice")
	}
	last := *cfg
	last.Policies = []config.Policy{{ID: 1, Name: "fast", Enabled: true, Tunnels: []string{"a", "b"}, AllTraffic: true}}
	d.swapConfig(&last)
	if len(d.picks) != 0 {
		t.Errorf("still chosen: %v", d.picks)
	}
}
