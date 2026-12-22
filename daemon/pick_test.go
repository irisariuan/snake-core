package daemon

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
)

// A policy that picked a tunnel of the router's policy: its connections
// are registered for that tunnel (never tagged), and the pass is asked for
// it. Without the router offering the pick, the router's policy chooses.
func TestPickedTunnel(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"wgc1", "skx1"}, Active: "wgc1",
		Choices: []router.Choice{{ID: 9, Tunnel: "skx1", Name: "US server", Active: "skx1", Direct: true}}}
	info := func() router.Info {
		return router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}}
	}
	f, err := routertest.Start(info())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	asked := make(chan router.PassRequest, 20)
	f.SetIssue(func(req router.PassRequest, id string) (string, error) {
		asked <- req
		return srv.Pass(id, req.Pin, req.MambaKey)
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.RouterPort = int(f.Addr().Port())
	place := func(tunnel string) map[string]config.Place {
		return map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps", RouterTunnel: tunnel}}
	}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "picks", Enabled: true, CIDRs: []string{"127.0.0.1/32"}, KillSwitch: config.Ptr(true), AtRouters: place("skx1")},
		{ID: 2, Name: "automatic", Enabled: true, CIDRs: []string{"10.98.0.0/24"}, AtRouters: place("")},
	}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.eng.Set(decide.New(cfg, nil), nil)
	defer d.stopDirects()

	refused := false
	port := uint16(50000)
	// open makes a connection and returns the router policy id it was
	// registered for (0: none) and how the app words its way.
	open := func() (int, string) {
		t.Helper()
		before := len(f.Flows())
		port++
		d.eng.TCP(netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), port), netip.MustParseAddrPort(l.Addr().String()), func() (net.Conn, error) {
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() { refused = true })
		id := 0
		if fl := f.Flows(); len(fl) > before {
			id = fl[len(fl)-1].Policy
		}
		recs := d.Records()
		if len(recs) != int(port-50000) {
			t.Fatalf("records: %+v", recs)
		}
		newest := recs[0]
		for _, r := range recs {
			if r.Time.After(newest.Time) {
				newest = r
			}
		}
		return id, newest.Way
	}
	look := func() []PolicyWay {
		t.Helper()
		if st := d.CheckHome(context.Background()); st.State != HomeAt || st.Error != "" {
			t.Fatalf("home: %+v", st)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.policyWaysLocked(f.PublicKey(), false, nil)
	}

	ways := look()
	if got, want := ways[0].Text, "Connected through router “Flat” to “Tokyo apps · US server”"; got != want {
		t.Errorf("the pick: %q, want %q", got, want)
	}
	if got, want := ways[1].Text, "Connected through router “Flat” to “Tokyo apps”"; got != want {
		t.Errorf("without a pick: %q, want %q", got, want)
	}
	if id, way := open(); id != 9 || way != "Connected through router “Flat” to “Tokyo apps · US server”" {
		t.Errorf("registered for %d, %q", id, way)
	}
	select {
	case req := <-asked:
		if req.Policy != 9 {
			t.Errorf("a pass was asked for policy %d", req.Policy)
		}
	case <-time.After(10 * time.Second):
		t.Error("no pass was asked for the pick")
	}
	if ds := d.Directs(); len(ds) != 1 || ds[0].RouterTunnel != "skx1" || ds[0].RouterTunnelName != "US server" {
		t.Errorf("direct paths: %+v", ds)
	}

	// The picked tunnel is down: the router carries the pick over the
	// policy's tunnel, and the words do not name the pick.
	pol.Choices[0].Active, pol.Choices[0].Direct = "wgc1", false
	f.SetInfo(info())
	if got, want := look()[0].Text, "Connected through router “Flat” to “Tokyo apps”"; got != want {
		t.Errorf("the pick is down: %q, want %q", got, want)
	}
	if id, _ := open(); id != 9 {
		t.Errorf("the pick is down: registered for %d", id)
	}
	if ds := d.Directs(); len(ds) != 0 {
		t.Errorf("still direct: %+v", ds)
	}

	// The router does not offer the pick any more: the first connection it
	// refuses makes the device look again, and then it is as without one.
	pol.Choices = nil
	f.SetInfo(info())
	select {
	case <-d.homeKick:
	default:
	}
	refused = false
	open()
	if !refused {
		t.Error("a pick that is gone was registered")
	}
	select {
	case <-d.homeKick:
	default:
		t.Error("no new look at the router after it refused a pick")
	}
	look()
	refused = false
	id, way := open()
	if refused {
		t.Error("not offered: the connection was refused")
	}
	if want := map[string]int{"tag": 0, "register": 4}[d.Status().Home.Marking]; id != want {
		t.Errorf("not offered: registered for %d, want %d", id, want)
	}
	if way != "Connected through router “Flat” to “Tokyo apps”" {
		t.Errorf("not offered: %q", way)
	}
}
