package daemon

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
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
			busy := d.direct.asking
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
}
