package daemon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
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
	defer endDirects(d)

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

// Everything that goes out through one tunnel of the router shares one
// session with its server: the server lets the device have only one, and a
// second pass would end the first (checked with the server's own book).
func TestPicksShareOneSession(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"skx1", "wgc1"}, Active: "skx1", Direct: true,
		Choices: []router.Choice{{ID: 9, Tunnel: "skx1", Name: "US server", Active: "skx1", Direct: true}}}
	info := func() router.Info {
		return router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}}
	}
	f, err := routertest.Start(info())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	book := pass.NewBook(pass.Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}})
	var mu sync.Mutex
	var asked, booked []string
	f.SetIssue(func(req router.PassRequest, id string) (string, error) {
		g, err := book.Issue(auth.Device{Name: "router"}, tunnel.Params{}, pass.Request{Name: req.Name, Pin: req.Pin, MambaKey: req.MambaKey})
		if err != nil {
			return "", err
		}
		mu.Lock()
		asked, booked = append(asked, fmt.Sprint(req.Policy)), append(booked, g.ID)
		mu.Unlock()
		return srv.Pass(id, req.Pin, req.MambaKey)
	})
	passes := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(asked, " ")
	}

	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.RouterPort = int(f.Addr().Port())
	for i, tunnel := range []string{"skx1", "gone", ""} {
		cfg.Policies = append(cfg.Policies, config.Policy{ID: i + 1, Name: fmt.Sprint("p", i), Enabled: true, CIDRs: []string{"10.99.0.0/24"},
			AtRouters: map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps", RouterTunnel: tunnel}}})
	}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.eng.Set(decide.New(cfg, nil), nil)
	defer endDirects(d)
	up := func(why string, n int) {
		t.Helper()
		var ds []DirectStatus
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
			ds = d.Directs()
			ok := len(ds) == n
			for _, s := range ds {
				ok = ok && s.State == "up"
			}
			if ok {
				return
			}
		}
		t.Fatalf("%s: %+v", why, ds)
	}

	d.CheckHome(context.Background())
	up("one session for all", 3) // each router policy or pick has its line
	if got := passes(); got != "4" {
		t.Fatalf("passes asked for %q, want one", got)
	}
	if n := len(book.Renew("router", booked)); n != 1 || len(d.direct.paths) != 1 {
		t.Errorf("%d passes held, %d paths", n, len(d.direct.paths))
	}

	// The router's policy moves away; the pick keeps the session, and the
	// next pass is asked for the pick.
	pol.Active, pol.Direct = "wgc1", false
	f.SetInfo(info())
	d.CheckHome(context.Background())
	up("only the pick", 1)
	if got := passes(); got != "4" {
		t.Errorf("passes asked for %q: the session was not kept", got)
	}
	alive, _, _ := f.Passes()
	f.EndPass(alive[0])
	for end := time.Now().Add(10 * time.Second); passes() == "4" && time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
	}
	up("a new pass", 1)
	if got := passes(); got != "4 9" {
		t.Errorf("passes asked for %q, want the second for the pick", got)
	}
}

// A router that keeps its devices on one tunnel moves the policy when it
// gives the pass: the session stays, under the new tunnel.
func TestDirectPolicyMoves(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"wgc1", "skx1"}, Active: "wgc1", Direct: true}
	info := func() router.Info {
		return router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}}
	}
	f, err := routertest.Start(info())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var asked atomic.Int32
	f.SetIssue(func(req router.PassRequest, id string) (string, error) {
		asked.Add(1)
		return srv.Pass(id, req.Pin, req.MambaKey)
	})
	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, CIDRs: []string{"10.99.0.0/24"},
		AtRouters: map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}}}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.eng.Set(decide.New(cfg, nil), nil)
	defer endDirects(d)
	d.CheckHome(context.Background())
	select {
	case <-d.homeKick:
	case <-time.After(10 * time.Second):
		t.Fatal("no look at the router after it moved the policy")
	}
	pol.Active = "skx1"
	f.SetInfo(info())
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && (len(d.Directs()) != 1 || d.Directs()[0].State != "up"); time.Sleep(30 * time.Millisecond) {
	}
	d.CheckHome(context.Background())
	if ds := d.Directs(); len(ds) != 1 || ds[0].State != "up" || asked.Load() != 1 {
		t.Errorf("after the move: %+v, %d passes asked", ds, asked.Load())
	}
}

// A router that keeps refusing connections is not looked at for each one.
func TestLookAfterRefusal(t *testing.T) {
	d := &Daemon{homeKick: make(chan struct{}, 1)}
	n := 0
	for range 100 {
		d.lookAfterRefusal()
		select {
		case <-d.homeKick:
			n++
		default:
		}
	}
	if n != 1 {
		t.Errorf("%d looks", n)
	}
}
