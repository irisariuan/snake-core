package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
)

// endDirects stops the direct paths and waits for them: one that still
// connects would log after its test.
func endDirects(d *Daemon) {
	d.direct.mu.Lock()
	paths := slices.Collect(maps.Values(d.direct.paths))
	d.direct.mu.Unlock()
	d.stopDirects()
	for _, p := range paths {
		<-p.done
	}
}

// At home, a policy handed to a router policy whose tunnel is snakey
// gets a direct session with the far server: the device asks the router
// for a pass, connects with the token, sends heartbeats, asks for a new
// pass when the router ends the old one, and stops (cancelling the pass)
// when the router no longer offers it direct.
func TestDirectAtHome(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"skx1"}, Active: "skx1", Direct: true}
	f, err := routertest.Start(router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var mu sync.Mutex
	var askedList []router.PassRequest
	asked := func() []router.PassRequest {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(askedList)
	}
	f.SetIssue(func(req router.PassRequest, id string) (string, error) {
		mu.Lock()
		askedList = append(askedList, req)
		mu.Unlock()
		return srv.Pass(id, req.Pin, req.MambaKey)
	})

	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.Mode = config.ModeConnected
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Tunnels = []config.Tunnel{{ID: "own", Type: config.TypeWireGuard}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "far", Enabled: true, Tunnels: []string{"own"}, CIDRs: []string{"10.99.0.0/24"},
		AtRouters: map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}}}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d := &Daemon{path: filepath.Join(dir, "config.json"), sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.eng.Set(decide.New(cfg, nil), nil)
	defer endDirects(d)

	if st := d.CheckHome(context.Background()); st.State != HomeAt {
		t.Fatalf("home: %+v", st)
	}
	waitUp := func(why string) DirectStatus {
		t.Helper()
		var ds []DirectStatus
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if ds = d.Directs(); len(ds) == 1 && ds[0].State == "up" {
				return ds[0]
			}
		}
		t.Fatalf("%s: not up: %+v", why, ds)
		return DirectStatus{}
	}
	st := waitUp("first pass")
	if st.RouterPolicy != "Tokyo apps" || st.RouterName != "Flat" || st.Protocol == "" {
		t.Errorf("status: %+v", st)
	}
	if s := d.Status(); len(s.Directs) != 1 {
		t.Errorf("status has no directs: %+v", s.Directs)
	}
	// Only public keys went to the router, the same ones each time.
	id, err := d.passIdentity()
	if a := asked(); err != nil || len(a) != 1 || a[0].Pin != id.Pin || a[0].MambaKey != id.MambaPub || a[0].Policy != 4 {
		t.Fatalf("asked %+v (identity %v)", a, err)
	}
	// The store beside the configuration: private to this user, with
	// the router's address for asking it away from home.
	fi, err := os.Stat(d.directFile())
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("store: %v %v", fi, err)
	}
	var store directStore
	b, _ := os.ReadFile(d.directFile())
	if json.Unmarshal(b, &store) != nil || store.Routers[f.PublicKey()] != f.Addr().String() {
		t.Errorf("store: %s", b)
	}

	// Traffic goes through the session, as the pass's device.
	p := d.direct.paths[directSpec{router: f.PublicKey(), policy: pol}.pathKey()]
	if p == nil {
		t.Fatal("no path")
	}
	c, err := p.DialContext(context.Background(), "tcp", "10.99.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "snakey "+snakeytest.Device.String() {
		t.Errorf("through the direct session: %q", got)
	}

	// Heartbeats keep the pass.
	time.Sleep(2500 * time.Millisecond)
	alive, _, beats := f.Passes()
	if beats < 2 || len(alive) != 1 {
		t.Errorf("after 2.5 s: alive %v, %d heartbeats", alive, beats)
	}

	// The router ends the pass: the device asks for a new one.
	f.EndPass(alive[0])
	for end := time.Now().Add(10 * time.Second); len(asked()) < 2 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
	}
	waitUp("second pass")
	if n := len(asked()); n != 2 {
		t.Fatalf("asked %d times", n)
	}
	_, cancelled, _ := f.Passes()
	if !slices.Contains(cancelled, alive[0]) {
		t.Errorf("the ended pass was not cancelled: %v", cancelled)
	}

	// The router's policy is no longer direct: the session stops and its
	// pass is cancelled.
	pol.Direct = false
	f.SetInfo(router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}})
	d.CheckHome(context.Background())
	if ds := d.Directs(); len(ds) != 0 {
		t.Fatalf("still direct: %+v", ds)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if alive, _, _ := f.Passes(); len(alive) == 0 {
			return
		}
	}
	alive, _, _ = f.Passes()
	t.Errorf("passes left at the router: %v", alive)
}

// loopTunnel stands in for the device's tunnel to its router: it dials
// on this machine.
type loopTunnel struct{}

func (loopTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}
func (loopTunnel) Has(netip.Addr) bool                   { return true }
func (loopTunnel) DNS() []netip.Addr                     { return nil }
func (loopTunnel) Close()                                {}
func (loopTunnel) refresh()                              {}
func (loopTunnel) setOffline(bool)                       {}
func (loopTunnel) counters() (uint64, uint64, time.Time) { return 0, 0, time.Time{} }

// Away, a policy that hands its connections to a saved router, and that
// uses a direct router policy there, gets a direct path too: the router
// is asked through the device's tunnel to it, at its address from home.
func TestDirectAway(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Active: "skx1", Direct: true}
	f, err := routertest.Start(router.Info{Version: "v2.1.0", Policies: []router.Policy{pol}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.SetIssue(func(req router.PassRequest, id string) (string, error) { return srv.Pass(id, req.Pin, req.MambaKey) })

	sys := fakeSys{} // no router on this network
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "home", Type: config.TypeWireGuard}}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat", Tunnel: "home"}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "far", Enabled: true, Action: config.ActionVia, Via: f.PublicKey(), CIDRs: []string{"10.99.0.0/24"},
			AtRouters: map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}},
		{ID: 2, Name: "via, router decides", Enabled: true, Action: config.ActionVia, Via: f.PublicKey(), CIDRs: []string{"10.98.0.0/24"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1),
		tunnels: map[string]running{"home": loopTunnel{}}}
	d.eng.Set(decide.New(cfg, nil), nil)
	defer endDirects(d)

	// Never at home yet: the router's address is not known.
	if st := d.CheckHome(context.Background()); st.State != HomeAway {
		t.Fatalf("state: %+v", st)
	}
	if ds := d.Directs(); len(ds) != 0 {
		t.Fatalf("direct without the router's address: %+v", ds)
	}
	d.rememberRouter(f.PublicKey(), f.Addr(), nil)
	d.CheckHome(context.Background())
	var ds []DirectStatus
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ds = d.Directs(); len(ds) == 1 && ds[0].State == "up" {
			break
		}
	}
	if len(ds) != 1 || ds[0].State != "up" || !ds[0].Away || ds[0].RouterName != "Flat" {
		t.Fatalf("away: %+v", ds)
	}
	// The router stops answering: the path still shows the session past it.
	place := config.Place{Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}
	hops := d.routerPath(t.Context(), cfg.Routers[0], place, true, nil, router.Info{})
	if len(hops) != 2 || hops[0].State != HopSkipped || hops[1].State != HopStraight || hops[1].Name != "Tokyo apps" {
		t.Errorf("path of a silent router: %+v", hops)
	}
}

// A pass answer must be signed by the expected router; a far server that
// cannot be reached is a failure (backing off), never "up"; and a stopped
// daemon starts no direct path again.
func TestDirectFailures(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	pol := router.Policy{ID: 4, Name: "Tokyo apps", Active: "skx1", Direct: true}
	f, err := routertest.Start(router.Info{Version: "v2.1.0", Policies: []router.Policy{pol}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var mu sync.Mutex
	asked := 0
	f.SetIssue(func(req router.PassRequest, id string) (string, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		return srv.Pass(id, req.Pin, req.MambaKey)
	})
	sys := fakeSys{}
	cl := router.New(f.Addr(), sys.DialDirect)
	other, _ := routertest.Start(router.Info{})
	defer other.Close()
	if _, err := cl.Pass(context.Background(), router.PassRequest{Policy: 4, Pin: "x"}, other.PublicKey()); err == nil {
		t.Fatal("a pass from another router's key was taken")
	}

	srv.Close() // the far server is gone
	mu.Lock()
	asked = 0
	mu.Unlock()
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.setDirects([]directSpec{{router: f.PublicKey(), routerName: "Flat", policy: pol, client: cl}})
	var ds []DirectStatus
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		ds = d.Directs()
		if len(ds) == 1 && ds[0].State == "up" {
			t.Fatalf("up with the far server gone: %+v", ds)
		}
		if len(ds) == 1 && ds[0].State == "waiting" {
			break
		}
	}
	mu.Lock()
	n := asked
	mu.Unlock()
	if len(ds) != 1 || ds[0].State != "waiting" || ds[0].Error == "" || n != 1 {
		t.Fatalf("far server down: %+v, asked %d times", ds, n)
	}
	t.Logf("failure: %s", ds[0].Error)
	d.stopDirects()
	d.setDirects([]directSpec{{router: f.PublicKey(), policy: pol, client: cl}})
	if ds := d.Directs(); len(ds) != 0 {
		t.Fatalf("a stopped daemon started a direct path: %+v", ds)
	}
}

// A direct session that ends is opened again with the same pass while the
// pass's grace time runs; a pass without one is asked for again.
func TestDirectRejoinsInGrace(t *testing.T) {
	for _, grace := range []int{30, 0} {
		t.Run(fmt.Sprintf("grace %d s", grace), func(t *testing.T) {
			srv, err := snakeytest.Start()
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			srv.Grace = grace
			pol := router.Policy{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"skx1"}, Active: "skx1", Direct: true}
			f, err := routertest.Start(router.Info{Version: "v2.1.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{pol}})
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
			cfg.Tunnels = []config.Tunnel{{ID: "own", Type: config.TypeWireGuard}}
			cfg.Policies = []config.Policy{{ID: 1, Name: "far", Enabled: true, Tunnels: []string{"own"}, CIDRs: []string{"10.99.0.0/24"},
				AtRouters: map[string]config.Place{f.PublicKey(): {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}}}
			cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat"}}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			d := &Daemon{path: filepath.Join(t.TempDir(), "config.json"), sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
			d.eng.Set(decide.New(cfg, nil), nil)
			defer endDirects(d)
			if st := d.CheckHome(context.Background()); st.State != HomeAt {
				t.Fatalf("home: %+v", st)
			}
			waitUp := func(why string, after time.Time) {
				t.Helper()
				var ds []DirectStatus
				for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					if ds = d.Directs(); len(ds) == 1 && ds[0].State == "up" && ds[0].Since.After(after) {
						return
					}
				}
				t.Fatalf("%s: not up: %+v", why, ds)
			}
			waitUp("first session", time.Time{})
			// The session ends, as after an outage or a network change.
			cut := time.Now()
			srv.Kick()
			waitUp("after the session ended", cut)
			want := int32(1) // the same pass again
			if grace == 0 {
				want = 2 // a new pass
			}
			if n := asked.Load(); n != want {
				t.Fatalf("asked the router %d times, want %d", n, want)
			}
		})
	}
}
