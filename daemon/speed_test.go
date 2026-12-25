package daemon

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/speedtest"
)

// speedExit is a tunnel whose downloads answer, and counts them.
func speedExit(t *testing.T, handler http.HandlerFunc) (*exitTunnel, *atomic.Int32) {
	t.Helper()
	e := newExit(t, func() string { return "" })
	n := &atomic.Int32{}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		handler(w, r)
	}))
	t.Cleanup(web.Close)
	e.web = web.Listener.Addr().String()
	old := speedURL
	speedURL = "http://speed.example/down"
	t.Cleanup(func() { speedURL = old })
	return e, n
}

func download(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 2<<20)) }

func speedDaemon(t *testing.T, a, b *exitTunnel) *Daemon {
	t.Helper()
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "fast", Enabled: true, Tunnels: []string{"a", "b"}, Selection: config.SelectSpeed, AllTraffic: true}}
	d, _ := controlDaemon(t, cfg)
	d.tunnels["a"], d.tunnels["b"] = a, b
	d.eng.Set(decide.New(cfg, nil), map[string]engine.Tunnel{"a": a, "b": b})
	return d
}

// useTunnel sends a connection where the policy says.
func useTunnel(t *testing.T, d *Daemon) {
	t.Helper()
	c, err := d.eng.DialOwn(t.Context(), netip.AddrPort{}, "203.0.113.7", 443)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// speedsDone waits until no speed is being measured.
func speedsDone(t *testing.T, d *Daemon) {
	t.Helper()
	for range 500 {
		d.mu.Lock()
		busy := d.speedStop != nil
		d.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("still measuring")
}

func TestSpeedIsMeasured(t *testing.T) {
	a, na := speedExit(t, download)
	b, nb := speedExit(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	d := speedDaemon(t, a, b)
	var costs atomic.Bool
	costs.Store(true)
	d.Metered = costs.Load
	look := func() {
		t.Helper()
		d.checkDue(t.Context())
		speedsDone(t, d)
	}
	look() // finds that they answer
	look()
	if na.Load()+nb.Load() != 0 {
		t.Fatal("measured though nothing was used")
	}
	useTunnel(t, d)
	look()
	if na.Load()+nb.Load() != 0 {
		t.Fatal("measured where data costs")
	}
	costs.Store(false)
	d.MeteredChanged()
	look()
	if na.Load() != 1 || nb.Load() != 1 {
		t.Fatalf("measured %d and %d times", na.Load(), nb.Load())
	}
	if h := d.health["a"]; h.Mbps <= 0 || h.SpeedError != "" || h.SpeedChecked.IsZero() {
		t.Errorf("%+v", h.TunnelHealth)
	}
	if h := d.health["b"]; h.Mbps != 0 || h.SpeedError == "" {
		t.Errorf("%+v", h.TunnelHealth)
	}
	if got := d.picks[1].id; got != "a" {
		t.Errorf("chose %q", got)
	}
	useTunnel(t, d)
	look()
	d.mu.Lock()
	d.recheckLocked(true) // another network: not again so soon
	kept := d.health["a"].Mbps
	d.mu.Unlock()
	look()
	useTunnel(t, d)
	look()
	if na.Load() != 1 || nb.Load() != 1 || kept <= 0 {
		t.Errorf("measured again too soon: %d, %d; kept %v", na.Load(), nb.Load(), kept)
	}
}

// Another network ends a test on its way, which then says nothing.
func TestSpeedTestIsGivenUp(t *testing.T) {
	began := make(chan struct{}, 2)
	slow := func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 1<<20))
		w.(http.Flusher).Flush()
		began <- struct{}{}
		<-r.Context().Done()
	}
	a, na := speedExit(t, slow)
	b, nb := speedExit(t, slow)
	d := speedDaemon(t, a, b)
	d.checkDue(t.Context())
	useTunnel(t, d)
	d.checkDue(t.Context())
	<-began
	d.checkDue(t.Context()) // one at a time
	d.mu.Lock()
	d.stopSpeedLocked()
	d.mu.Unlock()
	speedsDone(t, d)
	if h := d.health["a"]; !h.SpeedChecked.IsZero() || na.Load()+nb.Load() != 1 {
		t.Errorf("%+v, %d tests", h.TunnelHealth, na.Load()+nb.Load())
	}
}

func TestSpeedDue(t *testing.T) {
	d := &Daemon{speedTried: map[string]time.Time{}}
	now := time.Now()
	good := TunnelHealth{OK: true, Checked: now, SpeedChecked: now, Mbps: 5}
	with := func(f func(*TunnelHealth)) TunnelHealth { h := good; f(&h); return h }
	for _, c := range []struct {
		name  string
		h     TunnelHealth
		tried time.Duration // ago; 0: never
		used  time.Duration // ago; 0: never
		want  bool
	}{
		{"new", TunnelHealth{OK: true, Checked: now}, 0, time.Second, true},
		{"new and nothing used", TunnelHealth{OK: true, Checked: now}, 0, 0, false},
		{"no answer yet", TunnelHealth{}, 0, time.Second, false},
		{"a miss", with(func(h *TunnelHealth) { h.fails = 1 }), 2 * time.Hour, time.Second, false},
		{"counts", good, 30 * time.Minute, time.Second, false},
		{"an hour later", good, time.Hour, time.Second, true},
		{"not used since", good, time.Hour, 2 * time.Hour, false},
		{"failed a moment ago", with(func(h *TunnelHealth) { h.SpeedError = "x" }), time.Minute, time.Second, false},
		{"failed", with(func(h *TunnelHealth) { h.SpeedError = "x" }), 11 * time.Minute, time.Second, true},
		{"another network", with(func(h *TunnelHealth) { h.speedOld = true }), 11 * time.Minute, time.Second, true},
	} {
		delete(d.speedTried, "a")
		if c.tried > 0 {
			d.speedTried["a"] = now.Add(-c.tried)
		}
		var used time.Time
		if c.used > 0 {
			used = now.Add(-c.used)
		}
		if got := d.speedDueLocked("a", c.h, used, now); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// The choice waits until every tunnel was measured, and is made anew when the
// person changes what it goes by.
func TestChoosesBySpeed(t *testing.T) {
	cfg := healthConfig()
	all := []string{"a", "b", "c"}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "speed", Enabled: true, Tunnels: all, Selection: config.SelectSpeed, AllTraffic: true},
		{ID: 2, Name: "balanced", Enabled: true, Tunnels: all, Selection: config.SelectBalanced, AllTraffic: true},
	}
	d, _ := controlDaemon(t, cfg)
	costs := false
	d.Metered = func() bool { return costs }
	d.health = map[string]healthOf{}
	now := time.Now()
	set := func(id string, ms, mbps float64) {
		h := TunnelHealth{Checked: now, OK: true, RTTMs: ms, Mbps: mbps}
		if mbps > 0 {
			h.SpeedChecked = now
		}
		d.health[id] = healthOf{d.tunnels[id], h}
	}
	step := func(when string, want map[int]string) {
		t.Helper()
		if got := d.picksLocked(now); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, id := range all {
		d.tunnels[id] = &exitTunnel{}
	}
	set("a", 20, 0)
	set("b", 200, 0)
	set("c", 10, 0)
	step("none measured: by the answer", map[int]string{1: "c", 2: "c"})
	set("a", 20, 50)
	set("b", 200, 100)
	step("one not measured", map[int]string{1: "c", 2: "c"})
	costs = true
	step("where data costs, by what is known", map[int]string{1: "b", 2: "a"})
	costs = false
	set("c", 10, 1)
	step("measured", map[int]string{1: "b", 2: "a"})
	now = now.Add(2 * switchHold)
	set("c", 1, 0)
	step("one connected anew", map[int]string{1: "b", 2: "a"})
	h := d.health["c"]
	h.SpeedChecked, h.SpeedError = now, "refused"
	d.health["c"] = h
	step("one refused", map[int]string{1: "b", 2: "a"})
	set("a", 20, 105)
	d.recheckLocked(true)
	for _, id := range all {
		h := d.health[id]
		h.stale, h.RTTMs = false, 20
		d.health[id] = h
	}
	step("another network, hardly faster", map[int]string{1: "b", 2: "a"})
	set("b", 20, 2)
	step("known here: at once", map[int]string{1: "a", 2: "a"})
	set("b", 20, 500)
	step("held, where it changed just now", map[int]string{1: "a", 2: "b"})
	d.freeChoiceLocked("b")
	step("not after the first test on another network", map[int]string{1: "b", 2: "b"})
	for i, id := range all {
		set(id, 20, []float64{speedtest.Slowest, 0, speedtest.Slowest}[i])
	}
	set("c", 10, speedtest.Slowest)
	step("the test does not work: by the answer", map[int]string{1: "c", 2: "c"})
	set("a", 20, 50)
	set("b", 20, 2)
	cfg.Policies[0].Selection = config.SelectLatency
	set("c", 10, 1)
	step("by the answer from now on", map[int]string{1: "c", 2: "a"})
}

// Only what a policy that chooses by speed uses, and may use, has its
// tunnels measured.
func TestSpeedUse(t *testing.T) {
	a, _ := speedExit(t, download)
	b, _ := speedExit(t, download)
	d := speedDaemon(t, a, b)
	useTunnel(t, d) // by a, the first
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range []struct {
		name string
		h    TunnelHealth
		n    speedNeed
		want bool
	}{
		{"its policy", TunnelHealth{}, speedNeed{tunnels: []string{"a", "b"}}, true},
		{"another policy", TunnelHealth{}, speedNeed{tunnels: []string{"b", "c"}}, false},
		{"another country", TunnelHealth{Country: "US"}, speedNeed{[]string{"a", "b"}, "JP"}, false},
	} {
		if got := !d.speedUseLocked(c.h, []speedNeed{c.n}).IsZero(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestSpeedNeeds(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "one", Enabled: true, Tunnels: []string{"a"}, Selection: config.SelectSpeed, AllTraffic: true},
		{ID: 2, Name: "answers", Enabled: true, Tunnels: []string{"b", "c"}, Selection: config.SelectLatency, AllTraffic: true},
	}
	for id, n := range healthNeeds(cfg, "") {
		if len(n.speeds) > 0 {
			t.Errorf("%s is measured", id)
		}
	}
	cfg.Policies[1].Selection = config.SelectBalanced
	if n := healthNeeds(cfg, ""); len(n["b"].speeds) != 1 || len(n["c"].speeds) != 1 || !n["b"].compare || len(n["a"].speeds) != 0 {
		t.Errorf("%+v", n)
	}
}

// A lookup the tunnel swallows makes it a slow one; a name that does not
// exist says nothing about it.
func TestSpeedLookupThroughTunnel(t *testing.T) {
	for _, timeout := range []bool{true, false} {
		dial := ownLookup(func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{Err: "failed", Name: "speed.example", IsTimeout: timeout}
		})
		mbps, err := speedtest.Measure(t.Context(), dial, "http://speed.example/", "test")
		if timeout && (err != nil || mbps != speedtest.Slowest) || !timeout && err == nil {
			t.Error(timeout, mbps, err)
		}
	}
}
