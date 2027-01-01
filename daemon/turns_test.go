package daemon

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// on join(...) and on leave(...) turn policies on and off as a person does, also where
// the device was moved while Snake did not run.
func TestNetworkTurnsPolicies(t *testing.T) {
	f, err := routertest.Start(router.Info{Version: "v1.4.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg := config.Default()
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Home"}}
	cfg.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "Switches", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"@rules 2.1", `on join("Home") -> turn_off("VPN")`, `on leave("Home") -> turn_on("VPN")`}},
		{ID: 2, Name: "VPN", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"@rules 2.1", "a.example"}},
	}
	d, _ := controlDaemon(t, cfg)
	d.eng.Set(decide.New(cfg, nil), nil)
	d.readPlace()
	home, away := fakeSys{gw: f.Addr().Addr()}, fakeSys{gw: netip.Addr{}}
	look := func(sys fakeSys, on bool) {
		t.Helper()
		d.sys = sys
		d.eng.LookingHome()
		d.CheckHome(context.Background())
		done := func() bool {
			d.mu.Lock()
			defer d.mu.Unlock()
			return !d.turning && len(d.turns) == 0
		}
		for range 500 {
			if done() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := d.Config().Policies[1].Enabled; got != on {
			t.Errorf("at %+v it is on: %v", sys, got)
		}
		if _, known := d.eng.Placed(); !known {
			t.Error("it is never known where the device is")
		}
	}
	look(home, false)
	if b, err := os.ReadFile(d.lastPlace()); err != nil || string(b) != f.PublicKey() {
		t.Errorf("%q %v", b, err)
	}
	look(away, true)
	look(home, false)
	d.readPlace() // it starts again elsewhere
	look(away, true)
	if b, err := os.ReadFile(d.lastPlace()); err != nil || len(b) > 0 {
		t.Errorf("%q %v", b, err)
	}
}

// A switch that is saved and waits for a tunnel that opens is not in use yet.
func TestTurnNotInUse(t *testing.T) {
	cfg := config.Default()
	cfg.Routers = []config.Router{{Key: "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=", Name: "Home"}}
	cfg.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "Switches", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"@rules 2.1", `on leave("Home") -> turn_on("VPN")`}},
		{ID: 2, Name: "VPN", Tunnels: []string{"t"}, Domains: []string{"@rules 2.1", "a.example"}},
	}
	d, _ := controlDaemon(t, cfg)
	d.eng.Set(decide.New(cfg, nil), nil)
	d.eng.HomeKnown(cfg.Routers[0].Key, nil)
	d.applying.Lock()
	n, _, err := d.editable()
	if err != nil {
		t.Fatal(err)
	}
	n.Policies[1].Enabled = true // by hand
	done := make(chan error, 1)
	go func() { done <- d.SetConfig(n) }()
	saved := func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.next != nil }
	for !saved() {
		time.Sleep(time.Millisecond)
	}
	d.sys = fakeSys{}
	d.CheckHome(context.Background())
	time.Sleep(50 * time.Millisecond)
	if _, known := d.eng.Placed(); known {
		t.Error("it is not in use yet")
	}
	d.applying.Unlock()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for range 500 {
		if _, known := d.eng.Placed(); known {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("it never ends")
}
