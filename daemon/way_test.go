package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
)

func wayConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.Tunnels = []config.Tunnel{
		{ID: "wg", Name: "Home WG", Type: config.TypeWireGuard},
		{ID: "spare", Name: "Spare", Type: config.TypeWireGuard},
		{ID: "to-home", Name: "To Home", Type: config.TypeWireGuard},
	}
	cfg.Routers = []config.Router{{Key: "k", Name: "Home", Tunnel: "to-home"}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "tunnel", Enabled: true, Tunnels: []string{"wg", "spare"}, AllTraffic: true},
		{ID: 2, Name: "via", Enabled: true, Action: config.ActionVia, Via: "k", AllTraffic: true,
			AtRouters: map[string]config.Place{"k": {Action: config.PlaceRouterPolicy, RouterPolicy: "Snakey Tunnel"}}},
		{ID: 3, Name: "kill", Enabled: true, Tunnels: []string{"spare"}, KillSwitch: config.Ptr(true), AllTraffic: true},
		{ID: 4, Name: "plain", Enabled: true, Action: config.ActionDirect, AllTraffic: true},
		{ID: 5, Name: "off", Tunnels: []string{"wg"}, AllTraffic: true},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func ways(d *Daemon, at string, ds []DirectStatus) map[int]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[int]string{}
	for _, w := range d.policyWaysLocked(at, false, ds) {
		out[w.ID] = w.Text
	}
	return out
}

func TestPolicyWays(t *testing.T) {
	cfg := wayConfig(t)
	d := &Daemon{cfg: cfg, tunnels: map[string]running{"wg": loopTunnel{}, "to-home": loopTunnel{}}, waiting: map[string]time.Time{}}

	// Away.
	got := ways(d, "", nil)
	want := map[int]string{
		1: "Connected to tunnel “Home WG”",
		2: "Connected through router “Home” to “Snakey Tunnel”",
		3: "Blocked: no tunnel is up",
		4: "Not tunnelled",
		5: "Off",
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("away, policy %d: %q, want %q", id, got[id], w)
		}
	}

	// The first tunnel down: the next one carries it; a tunnel on its
	// way is said.
	delete(d.tunnels, "wg")
	d.tunnels["spare"] = loopTunnel{}
	if got := ways(d, "", nil)[1]; got != "Connected to tunnel “Spare”" {
		t.Errorf("fallback: %q", got)
	}
	delete(d.tunnels, "spare")
	d.waiting["spare"] = time.Time{}
	if got := ways(d, "", nil)[3]; got != "Connecting to tunnel “Spare”" {
		t.Errorf("waiting: %q", got)
	}
	delete(d.waiting, "spare")
	if got := ways(d, "", nil)[1]; got != "Not tunnelled: no tunnel is up" {
		t.Errorf("nothing up: %q", got)
	}

	// Away, the direct path to the router policy's server up: every
	// raced connection went straight.
	fast := []DirectStatus{{Router: "k", RouterPolicy: "Snakey Tunnel", Away: true, State: "up", RaceStat: engine.RaceStat{DirectWins: 4}}}
	if got := ways(d, "", fast)[2]; got != "Connected straight to the server of “Snakey Tunnel”" {
		t.Errorf("away straight: %q", got)
	}

	// At home: the router's policy; straight when faster; the router
	// not offering it.
	d.home = HomeStatus{State: HomeAt, Key: "k", Marking: "tag"}
	if got := ways(d, "k", nil)[2]; got != "Connected through router “Home” to “Snakey Tunnel”" {
		t.Errorf("home: %q", got)
	}
	// A tunnel policy without a choice at the router: the router's own
	// rules route it.
	if got := ways(d, "k", nil)[1]; got != "Connected through router “Home”" {
		t.Errorf("home, router decides: %q", got)
	}
	fast[0].Away = false
	if got := ways(d, "k", fast)[2]; got != "Connected straight to the server of “Snakey Tunnel”" {
		t.Errorf("home straight: %q", got)
	}
	// Both ways win races (at home they are about as fast): both are
	// named, with the split; before the first race, the pass is ready.
	fast[0].RaceStat = engine.RaceStat{DirectWins: 12, RouterWins: 18}
	if got := ways(d, "k", fast)[2]; got != "Connected through router “Home” to “Snakey Tunnel” and straight to its server (12 of 30 connections went straight)" {
		t.Errorf("home both: %q", got)
	}
	fast[0].RaceStat = engine.RaceStat{}
	if got := ways(d, "k", fast)[2]; got != "Connected through router “Home” to “Snakey Tunnel”; the straight way to its server is ready" {
		t.Errorf("home ready: %q", got)
	}
	fast[0].State = "connecting"
	if got := ways(d, "k", fast)[2]; got != "Connected through router “Home” to “Snakey Tunnel”" {
		t.Errorf("home, pass not up: %q", got)
	}
	d.home.Missing = []string{"Snakey Tunnel"}
	if got := ways(d, "k", nil)[2]; got != "Not tunnelled: router “Home” does not offer “Snakey Tunnel”" {
		t.Errorf("home missing: %q", got)
	}

	d.mu.Lock()
	ps := d.policyWaysLocked("", true, nil)
	d.mu.Unlock()
	if ps[0].Text != "Paused" || ps[4].Text != "Off" {
		t.Errorf("paused: %+v", ps)
	}
}

func TestPolicyWayMissing(t *testing.T) {
	cfg := wayConfig(t)
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "gone", Enabled: true, AllTraffic: true, Missing: []config.Missing{{Kind: config.MissingTunnel, ID: "work", Name: "Work"}}},
		{ID: 2, Name: "router", Enabled: true, AllTraffic: true, Tunnels: []string{"spare"}, Missing: []config.Missing{{Kind: config.MissingRouter, ID: "cabin", Name: "Cabin"}}},
		{ID: 4, Name: "via", Enabled: true, AllTraffic: true, Action: config.ActionVia, Via: "cabin", Missing: []config.Missing{{Kind: config.MissingRouter, ID: "cabin", Name: "Cabin"}}},
		{ID: 3, Name: "one left", Enabled: true, AllTraffic: true, Tunnels: []string{"wg"}, Missing: []config.Missing{{Kind: config.MissingTunnel, ID: "work", Name: "Work"}}},
		{ID: 5, Name: "choice", Enabled: true, AllTraffic: true, Missing: []config.Missing{{Kind: config.MissingChoice}}},
	}
	cfg.Mode, cfg.Routers = config.ModeIsolated, nil
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: cfg, tunnels: map[string]running{"wg": loopTunnel{}}, waiting: map[string]time.Time{}}
	for id, want := range map[int]string{
		1: "Blocked: tunnel “Work” is not on this device",
		2: "Blocked: no tunnel is up",
		3: "Connected to tunnel “Home WG”",
		4: "Blocked: router “Cabin” is not saved on this device",
		5: "Blocked: no tunnel is chosen",
	} {
		if got := ways(d, "", nil)[id]; got != want {
			t.Errorf("policy %d: %q, want %q", id, got, want)
		}
	}
}

func TestRecordWay(t *testing.T) {
	cfg := wayConfig(t)
	for _, c := range []struct {
		r    engine.Record
		want string
	}{
		{engine.Record{Via: "wg", Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Policy: 1}}, "Connected to tunnel “Home WG”"},
		{engine.Record{Via: "block", NoQUIC: true, Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Policy: 1}}, "Blocked: QUIC, so that the app takes TCP, which can be intercepted"},
		{engine.Record{Via: "direct", Elsewhere: true, Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Policy: 1, Country: "JP"}}, "Not tunnelled: no tunnel comes out in JP"},
		{engine.Record{Via: "router:Snakey Tunnel", Verdict: decide.Verdict{Action: config.ActionRouter, Matched: true, Place: "Home"}}, "Connected through router “Home” to “Snakey Tunnel”"},
		{engine.Record{Via: "router:Snakey Tunnel", Straight: true, Verdict: decide.Verdict{Action: config.ActionRouter, Matched: true, Place: "Home"}}, "Connected straight to the server of “Snakey Tunnel”"},
		{engine.Record{Via: "to-home", Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Policy: 2, Via: "Home", Place: "away"}}, "Connected through router “Home” to “Snakey Tunnel”"},
		{engine.Record{Via: "to-home", Straight: true, Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Policy: 2, Via: "Home", Place: "away"}}, "Connected straight to the server of “Snakey Tunnel”"},
		{engine.Record{Via: "direct", Verdict: decide.Verdict{Action: config.ActionDirect, Matched: true, Place: "Home", RouterDecides: true}}, "Connected through router “Home”"},
		{engine.Record{Via: "direct", Verdict: decide.Verdict{Action: config.ActionDirect, Matched: true, Place: "Home"}}, "Not tunnelled"},
		{engine.Record{Via: "direct", Verdict: decide.Verdict{Action: config.ActionTunnel, Matched: true, Place: "away"}}, "Not tunnelled: no tunnel was up"},
		{engine.Record{Via: "direct", Verdict: decide.Verdict{Action: config.ActionDirect}}, "Not tunnelled"},
		{engine.Record{Via: "block", Verdict: decide.Verdict{Action: config.ActionBlock, Matched: true}}, "Blocked"},
		{engine.Record{Via: "wg", Lookup: true}, ""},
	} {
		if got := recordWay(cfg, c.r); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}

// A test answers for the network the device is on: at a saved router the
// policy does what it says for that router.
func TestTestAtHome(t *testing.T) {
	cfg := wayConfig(t)
	cfg.Policies = cfg.Policies[1:2]
	d := &Daemon{cfg: cfg, eng: engine.New(nil)}
	v, err := d.Test(config.App{}, "example.com", netip.Addr{})
	if err != nil || v.Action != config.ActionTunnel || v.Place != "away" {
		t.Errorf("away: %+v %v", v, err)
	}
	d.eng.SetHome("k", nil)
	v, err = d.Test(config.App{}, "example.com", netip.Addr{})
	if err != nil || v.Action != config.ActionRouter || v.RouterPolicy != "Snakey Tunnel" || v.Place != "Home" {
		t.Errorf("at home: %+v %v", v, err)
	}
	// Without a choice for the router it goes via, the router decides.
	cfg.Policies[0].AtRouters = nil
	if v, err = d.Test(config.App{}, "example.com", netip.Addr{}); err != nil || v.Action != config.ActionRouter || v.RouterPolicy != "" {
		t.Errorf("the router decides: %+v %v", v, err)
	}
	cfg.Policies[0].AtRouters = map[string]config.Place{"k": {Action: config.ActionDirect}}
	if v, err = d.Test(config.App{}, "example.com", netip.Addr{}); err != nil || v.Action != config.ActionDirect {
		t.Errorf("direct: %+v %v", v, err)
	}
}
