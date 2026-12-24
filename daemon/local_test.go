package daemon

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
)

// At home, the snakey tunnel that ends at the router connects at the
// router's address on this network, even when its public address is
// stale (the public IP changed and the name still points to the old
// one). Away it goes back to the public address.
func TestSnakeyAtHomeUsesRouterAddress(t *testing.T) {
	f, err := routertest.Start(router.Info{Version: "v2.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	srv, err := snakeytest.StartAt(f.Addr().Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, err := snakey.Import(srv.Invite, "test mac")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Allow(c.Pin); err != nil {
		t.Fatal(err)
	}
	if err := srv.AllowMamba(c.Pin, c.Mamba.Pub); err != nil {
		t.Fatal(err)
	}
	stale := func(addr string) string {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		return net.JoinHostPort("192.0.2.1", port)
	}
	c.QUIC.Addr = stale(c.QUIC.Addr)
	c.Mamba.Addr = stale(c.Mamba.Addr)
	c.Transports = []string{"mamba", "quic"} // as the router offers them

	sys := fakeSys{gw: f.Addr().Addr()}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Tunnels = []config.Tunnel{{ID: "snk", Name: "Router", Type: config.TypeSnakey, Enabled: true, Conf: c.Text()}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"snk"}}}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat", Tunnel: "snk"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d.apply(cfg)
	defer d.apply(config.Default())

	tunnelStatus := func() TunnelStatus {
		for _, ts := range d.Status().Tunnels {
			if ts.ID == "snk" {
				return ts
			}
		}
		t.Fatal("no status for the tunnel")
		return TunnelStatus{}
	}
	if ts := tunnelStatus(); !strings.Contains(ts.Error, "server address 192.0.2.1") {
		t.Fatalf("at a stale address, the error should name it: %+v", ts)
	}

	if st := d.CheckHome(context.Background()); st.State != HomeAt {
		t.Fatalf("not home: %+v", st)
	}
	var ts TunnelStatus
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ts = tunnelStatus(); ts.Error == "" {
			break
		}
	}
	if ts.Error != "" || ts.LastHandshake == nil {
		t.Fatalf("at home: %+v", ts)
	}

	d.mu.Lock()
	tun := d.tunnels["snk"].(snakeyTunnel)
	d.mu.Unlock()
	if tun.Local() != f.Addr().Addr() {
		t.Fatalf("local address %v, want the router's %v", tun.Local(), f.Addr().Addr())
	}
	d.NetworkChanged()
	if tun.Local().IsValid() {
		t.Fatalf("still the router's address after the network changed: %v", tun.Local())
	}
}
