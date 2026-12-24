package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
)

// The names of a saved router's policies can be shown everywhere: as
// seen on its network (alone too, with no policy that uses a router
// yet), then away and with routing off, and refreshed through the
// tunnel to it.
func TestRouterPoliciesAwayFromHome(t *testing.T) {
	info := func(names ...string) router.Info {
		in := router.Info{Version: "v2.1.0", Flows: true, Policies: []router.Policy{}}
		for i, n := range names {
			in.Policies = append(in.Policies, router.Policy{ID: i + 1, Name: n, Tag: 27})
		}
		return in
	}
	f, err := routertest.Start(info("Tokyo apps", "Work"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	key := f.PublicKey()

	cfg := config.Default()
	cfg.Mode = config.ModeIsolated
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Tunnels = []config.Tunnel{{ID: "flat", Type: config.TypeWireGuard}}
	cfg.Routers = []config.Router{{Key: key, Name: "Flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	start := func(sys fakeSys, tunnels map[string]running) *Daemon {
		return &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1), tunnels: tunnels}
	}
	is := func(who string, got map[string][]string, want ...string) {
		t.Helper()
		if names, ok := got[key]; !ok || !slices.Equal(names, want) {
			t.Fatalf("%s: %v, want %v", who, got, want)
		}
	}
	off, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	if got := off.Status().RouterPolicies; len(got) != 0 {
		t.Fatalf("before the router was seen: %v", got)
	}

	d := start(fakeSys{gw: f.Addr().Addr()}, nil)
	if st := d.CheckHome(context.Background()); st.State != HomeAt || len(st.Policies) != 2 {
		t.Fatalf("alone, at a saved router: %+v", st)
	}
	is("at home", d.Status().RouterPolicies, "Tokyo apps", "Work")

	// Away, after a restart, with no tunnel to the router.
	d = start(fakeSys{}, nil)
	if st := d.CheckHome(context.Background()); st.State != HomeAway {
		t.Fatalf("away: %+v", st)
	}
	is("away", d.Status().RouterPolicies, "Tokyo apps", "Work")
	is("off", off.Status().RouterPolicies, "Tokyo apps", "Work")

	// With a tunnel to it, the router is asked again.
	cfg.Routers[0].Tunnel = "flat"
	d = start(fakeSys{}, map[string]running{"flat": loopTunnel{}})
	settle := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			d.direct.mu.Lock()
			busy := d.direct.stopAsk != nil
			d.direct.mu.Unlock()
			if !busy {
				return
			}
		}
		t.Fatal("still asking")
	}
	f.SetInfo(info("Tokyo apps", "Films"))
	d.CheckHome(context.Background())
	settle()
	is("through the tunnel", d.Status().RouterPolicies, "Tokyo apps", "Films")

	// It answered: not asked at every look, but when the person says so.
	f.SetInfo(info())
	d.CheckHome(context.Background())
	settle()
	is("just asked", d.Status().RouterPolicies, "Tokyo apps", "Films")
	d.askAgain()
	d.CheckHome(context.Background())
	settle()
	is("offers none", d.Status().RouterPolicies)

	// Another router at that address changes nothing.
	addr := f.Addr().String()
	f.Close()
	other, err := routertest.StartAt(addr, info("Not mine"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	d.askAgain()
	d.CheckHome(context.Background())
	settle()
	is("another router", d.Status().RouterPolicies)

	// A forgotten router's policies are not shown.
	c := *cfg
	c.Routers = nil
	if got := d.offeredBy(&c); len(got) != 0 {
		t.Fatalf("forgotten: %v", got)
	}
	// Nor kept.
	d.mu.Lock()
	d.cfg = &c
	d.mu.Unlock()
	d.CheckHome(context.Background())
	if s := readDirectStore(path + passesFile); len(s.Routers) != 0 || len(s.Offered) != 0 {
		t.Fatalf("a forgotten router is still in the file: %+v", s)
	}
	// Once stopped, the file is left alone.
	d.stopDirects()
	d.rememberRouter(key, f.Addr(), info("Late").Policies)
	if s := readDirectStore(path + passesFile); len(s.Offered) != 0 {
		t.Fatalf("saved after the stop: %+v", s)
	}
}

// deadTunnel is a tunnel through which nothing is reached; hang makes a
// dial wait for its context.
type deadTunnel struct {
	loopTunnel
	dials *atomic.Int32
	hang  bool
}

func (t deadTunnel) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	t.dials.Add(1)
	if t.hang {
		<-ctx.Done()
	}
	return nil, errors.New("no way")
}

// A router that does not answer through the tunnel is asked less and
// less often, and not at all offline or while paused; stopping ends the
// question under way.
func TestAskAwayBacksOff(t *testing.T) {
	const key = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "flat", Type: config.TypeWireGuard}}
	cfg.Routers = []config.Router{{Key: key, Name: "Flat", Tunnel: "flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	sys := fakeSys{}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1),
		tunnels: map[string]running{"flat": deadTunnel{dials: &dials}}}
	d.rememberRouter(key, netip.MustParseAddrPort("192.168.50.1:8444"), nil)
	idle := func() bool {
		d.direct.mu.Lock()
		defer d.direct.mu.Unlock()
		return d.direct.stopAsk == nil
	}
	settle := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !idle(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("still asking")
			}
		}
	}
	looks := func(what string, want int32) {
		t.Helper()
		dials.Store(0)
		for range 5 {
			d.CheckHome(context.Background())
			settle()
		}
		if n := dials.Load(); n != want {
			t.Fatalf("%s: asked %d times, want %d", what, n, want)
		}
	}
	wait := func() time.Duration {
		d.direct.mu.Lock()
		defer d.direct.mu.Unlock()
		return d.direct.asks[key].wait
	}
	due := func() {
		d.direct.mu.Lock()
		defer d.direct.mu.Unlock()
		a := d.direct.asks[key]
		a.next = time.Now()
		d.direct.asks[key] = a
	}
	looks("first", 1)
	for _, want := range []time.Duration{askRetry, 2 * askRetry, 4 * askRetry, 8 * askRetry, 16 * askRetry, askEvery, askEvery} {
		if got := wait(); got != want {
			t.Fatalf("waits %v, want %v", got, want)
		}
		due()
		looks("due", 1)
	}
	due()
	d.offline = true
	looks("offline", 0)
	d.offline = false
	d.eng.SetPause(engine.Pause{On: true})
	looks("paused", 0)
	d.eng.SetPause(engine.Pause{})
	d.askAgain()
	looks("starting over", 1)
	if got := wait(); got != askRetry {
		t.Fatalf("starting over waits %v", got)
	}

	d.tunnels["flat"] = deadTunnel{dials: &dials, hang: true}
	d.askAgain()
	dials.Store(0)
	d.CheckHome(context.Background())
	for end := time.Now().Add(5 * time.Second); dials.Load() == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	start := time.Now()
	d.stopDirects()
	settle()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the question outlived the stop by %v", took)
	}
}
