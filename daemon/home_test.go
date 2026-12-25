package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/tag"
	"golang.zx2c4.com/wireguard/tun"
)

// fakeSys is a network whose router is at gw; direct connections are real
// loopback sockets that carry out marks, like the platforms' own.
type fakeSys struct{ gw netip.Addr }

func (fakeSys) Device() tun.Device       { return nil }
func (fakeSys) Name() string             { return "test0" }
func (fakeSys) Mark() uint32             { return 0 }
func (fakeSys) Protect(netip.Addr) error { return nil }
func (fakeSys) Close() error             { return nil }
func (s fakeSys) Gateway() netip.Addr    { return s.gw }
func (fakeSys) App(string, netip.AddrPort, netip.AddrPort) config.App {
	return config.App{}
}
func (fakeSys) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	return tag.Dial(ctx, network, dst, nil)
}

func TestHome(t *testing.T) {
	f, err := routertest.Start(router.Info{Version: "v1.4.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{
		{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"wgc1"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A plain server that the "tagged" connection goes to.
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
	dst := netip.MustParseAddrPort(l.Addr().String())

	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "own", Type: config.TypeWireGuard}}
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "browser", Enabled: true, Tunnels: []string{"own"}, CIDRs: []string{"127.0.0.0/8"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "work", Enabled: true, Tunnels: []string{"own"}, Apps: []string{"name:Slack"}},
	}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	set := func(change func(*config.Config)) HomeStatus {
		t.Helper()
		c := *d.cfg
		change(&c)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		d.cfg = &c
		d.eng.Set(decide.New(&c, nil), nil)
		d.mu.Unlock()
		return d.CheckHome(context.Background())
	}

	if st := d.CheckHome(context.Background()); st.State != HomeOff || st.Router != "" {
		t.Fatalf("isolated mode: %+v", st)
	}
	// Connected, no router saved: the router here is reported, not trusted.
	st := set(func(c *config.Config) {
		c.Mode = config.ModeConnected
		c.RouterPort = int(f.Addr().Port())
	})
	if st.State != HomeFound || st.Key != f.PublicKey() || st.Fingerprint == "" || len(st.Policies) != 1 || st.Marking != "" {
		t.Fatalf("unknown router: %+v", st)
	}
	// Another router's key saved: this is not home.
	st = set(func(c *config.Config) {
		c.Routers = []config.Router{{Key: "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=", Group: "Office"}}
	})
	if st.State != HomeFound {
		t.Fatalf("a router with another key: %+v", st)
	}
	// This router's key saved: home.
	st = set(func(c *config.Config) {
		c.Routers = append(c.Routers, config.Router{Key: f.PublicKey(), Name: "Flat", Group: "Home", Tags: []string{"wifi 6"},
			Policies: map[int]string{1: "Tokyo apps", 2: "Work"}})
	})
	if st.State != HomeAt || len(st.Missing) != 1 || st.Missing[0] != "Work" || !strings.Contains(st.Error, "Work") {
		t.Fatalf("home: %+v", st)
	}
	wantMarking := "register"
	if routertest.SeesDSCP() {
		wantMarking = "tag"
	}
	if st.Marking != wantMarking {
		t.Fatalf("marking %q, want %q", st.Marking, wantMarking)
	}
	if got := d.Status().Home; got.State != HomeAt || got.Checked.IsZero() {
		t.Fatalf("status: %+v", got)
	}
	if st.Name != "Flat" || st.Group != "Home" {
		t.Fatalf("saved router: name %q, group %q", st.Name, st.Group)
	}
	// Per router: at this router, "work" uses its Tokyo apps policy
	// instead of the missing Work; the other router keeps its own choice.
	st = set(func(c *config.Config) {
		c.Routers[1].Policies = map[int]string{1: "Tokyo apps", 2: "Tokyo apps"}
		c.Routers[0].Policies = map[int]string{2: "Work"}
	})
	if st.State != HomeAt || len(st.Missing) != 0 || st.Error != "" {
		t.Fatalf("group choice: %+v", st)
	}
	// An empty choice for the group: the router routes it by itself.
	st = set(func(c *config.Config) { c.Routers[1].Policies = map[int]string{1: "Tokyo apps", 2: ""} })
	if len(st.Missing) != 0 || st.Error != "" {
		t.Fatalf("group choice none: %+v", st)
	}
	st = set(func(c *config.Config) { c.Routers[1].Policies = map[int]string{1: "Tokyo apps"} })

	// The network strips the tag (or the router cannot tell): connections
	// are registered instead, with the port they really come from.
	f.HideDSCP(true)
	if st = d.CheckHome(context.Background()); st.State != HomeAt || st.Marking != "register" {
		t.Fatalf("no tag seen: %+v", st)
	}
	d.eng.TCP(netip.MustParseAddrPort("198.18.0.1:50000"), dst, func() (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}, func() { t.Error("the connection was refused") })
	fl := f.Flows()
	if len(fl) != 1 || fl[0].Policy != 4 || fl[0].Proto != "tcp" || fl[0].Dst != dst.Addr().String() || fl[0].Port == 0 {
		t.Fatalf("registered connections: %+v", fl)
	}
	recs := d.Records()
	if len(recs) != 1 || recs[0].Via != "router:Tokyo apps" || recs[0].Error != "" {
		t.Fatalf("records: %+v", recs)
	}

	// Neither works: the kill switch decides, nothing leaves unmarked.
	f.SetInfo(router.Info{Version: "v1.4.0", Policies: []router.Policy{{ID: 4, Name: "Tokyo apps", Tag: 27}}})
	if st = d.CheckHome(context.Background()); st.State != HomeAt || st.Marking != "" || st.Error == "" {
		t.Fatalf("no marking possible: %+v", st)
	}
	refused := false
	d.eng.TCP(netip.MustParseAddrPort("198.18.0.1:50001"), dst, func() (net.Conn, error) {
		t.Error("a connection that cannot be marked was let out")
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}, func() { refused = true })
	if !refused {
		t.Error("kill switch did not refuse")
	}

	// A saved configuration is applied to the network as it was last
	// seen: the device stays at home, with no look in between.
	f.SetInfo(router.Info{Version: "v1.4.0", Flows: true, FlowSeconds: 30, Policies: []router.Policy{{ID: 4, Name: "Tokyo apps", Tag: 27}}})
	if st = d.CheckHome(context.Background()); st.State != HomeAt || st.Marking == "" {
		t.Fatalf("marking back: %+v", st)
	}
	saved := *d.cfg
	saved.Policies = append([]config.Policy(nil), saved.Policies...)
	saved.Policies[0].Name = "browser, renamed"
	d.mu.Lock()
	d.cfg = &saved
	d.eng.Set(decide.New(&saved, nil), nil)
	d.applyHomeLocked(&saved)
	d.mu.Unlock()
	if got := d.Status().Home; got.State != HomeAt || got.Marking == "" || got.Checked.IsZero() {
		t.Fatalf("after a save: %+v", got)
	}
	before := len(f.Flows())
	d.eng.TCP(netip.MustParseAddrPort("198.18.0.1:50002"), dst, func() (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}, func() { t.Error("a connection right after a save was refused") })
	if st.Marking == "register" && len(f.Flows()) != before+1 {
		t.Errorf("the connection after a save was not handed to the router")
	}

	// The router does not answer once or twice (busy, a moment without
	// Wi-Fi): still home. Only several looks in a row say it is gone.
	f.Close()
	for i := 1; i < HomeMisses; i++ {
		if st = d.CheckHome(context.Background()); st.State != HomeAt {
			t.Fatalf("no answer %d time(s): %+v", i, st)
		}
	}
	if st = d.CheckHome(context.Background()); st.State != HomeAway || st.Error == "" {
		t.Fatalf("router gone: %+v", st)
	}
	// On another network nothing is kept: one look decides.
	f2, err := routertest.StartAt(f.Addr().String(), router.Info{Version: "v1.4.0", Flows: true, Policies: []router.Policy{{ID: 4, Name: "Tokyo apps", Tag: 27}}})
	if err != nil {
		t.Fatal(err)
	}
	if st = d.CheckHome(context.Background()); st.State != HomeFound {
		t.Fatalf("another router at the same address: %+v", st)
	}
	f2.Close()
	d.mu.Lock()
	d.forgetRouterLocked()
	d.mu.Unlock()
	// The status says so until the next look: apps go by it to find the
	// profile that runs.
	if got := d.Status().Home; !got.Checked.IsZero() {
		t.Fatalf("still counts as looked at after a network change: %+v", got)
	}
	if st = d.CheckHome(context.Background()); st.State != HomeAway {
		t.Fatalf("after a network change: %+v", st)
	}
	if got := d.Status().Home; got.Checked.IsZero() {
		t.Fatalf("not looked at: %+v", got)
	}
	// No router at all.
	d.sys = fakeSys{}
	if st = d.CheckHome(context.Background()); st.State != HomeAway {
		t.Fatalf("no gateway: %+v", st)
	}
}

func TestCopies(t *testing.T) {
	f, err := routertest.Start(router.Info{Version: "v2.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var c router.CopyPolicy
	c.Name, c.Enabled, c.Tunnels, c.KillSwitch, c.Domains = "Streaming", true, []string{"Tokyo"}, true, []string{"**.video.example"}
	c.Leak.BlockDoH, c.Leak.IPv6, c.Leak.DNSServer = true, "block", "10.64.0.1"
	var d2 router.CopyPolicy
	d2.Name, d2.Enabled, d2.Tunnels, d2.CIDRs = "Work", true, []string{"wgc5"}, []string{"10.20.0.0/16"}
	f.SetCopies([]router.CopyPolicy{c, d2})

	sys := fakeSys{gw: f.Addr().Addr()}
	cfg := config.Default()
	cfg.RouterPort = int(f.Addr().Port())
	cfg.Tunnels = []config.Tunnel{{ID: "tk", Name: "Tokyo", Type: config.TypeWireGuard}, {ID: "home", Name: "To home", Type: config.TypeSnakey}}
	cfg.Policies = []config.Policy{{ID: 7, Name: "mine", Enabled: true, Tunnels: []string{"tk"}, Domains: []string{"a.example"}}}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, homeKick: make(chan struct{}, 1)}
	if _, err := d.Copies(context.Background()); err == nil || !strings.Contains(err.Error(), "not saved") {
		t.Fatalf("unsaved router: %v", err)
	}
	cfg.Routers = []config.Router{{Key: f.PublicKey(), Name: "Flat", Port: int(f.Addr().Port()), Tunnel: "home"}}
	// Until the router's owner opens copying, the person is told what
	// the router says to do.
	f.CloseCopying(true)
	if _, err := d.Copies(context.Background()); err == nil || !strings.Contains(err.Error(), "Let a device copy") {
		t.Fatalf("copying closed: %v", err)
	}
	f.CloseCopying(false)
	got, err := d.Copies(context.Background())
	if err != nil || got.Router != "Flat" || len(got.Policies) != 2 {
		t.Fatalf("copies: %+v %v", got, err)
	}
	copiesWithIcons(t, d, f, cfg)
	pols := CopyPolicies(cfg, got.Key, got.Policies)
	if len(pols) != 2 || pols[0].ID != 8 || pols[1].ID != 9 || pols[0].Folder != "Flat" {
		t.Fatalf("policies: %+v", pols)
	}
	if p := pols[0]; len(p.Tunnels) != 1 || p.Tunnels[0] != "tk" || !config.On(p.KillSwitch) || !config.On(p.Leak.BlockDoH) ||
		p.Leak.IPv6 != "block" || p.Leak.DNSServer != "10.64.0.1" || p.AtRouters[got.Key].Action != config.PlaceRouterDecides {
		t.Errorf("streaming: %+v", p)
	}
	// No tunnel of that name here: handed to the router through the tunnel to it.
	if p := pols[1]; p.Action != config.ActionVia || p.Via != got.Key || !p.Enabled {
		t.Errorf("work: %+v", p)
	}
	all := *cfg
	all.Policies = append(append([]config.Policy{}, cfg.Policies...), pols...)
	if err := all.Validate(); err != nil {
		t.Fatalf("copied policies do not validate: %v", err)
	}
	cfg.Routers[0].Tunnel = ""
	if p := CopyPolicies(cfg, got.Key, got.Policies)[1]; p.Enabled || p.Action != config.ActionDirect {
		t.Errorf("work without a way to the router: %+v", p)
	}
}

// copiesWithIcons goes through the helper's API as an app does, at a
// router that shows four icons.
func copiesWithIcons(t *testing.T, d *Daemon, f *routertest.Fake, cfg *config.Config) {
	t.Helper()
	h := d.Handler()
	call := func(method, path, body string) (int, Copies, string) {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		var c Copies
		json.Unmarshal(rr.Body.Bytes(), &c)
		return rr.Code, c, rr.Body.String()
	}
	f.SetCopyIcons([]int{42, 62, 10, 52})
	// An older app is told to update, with the router's words.
	if code, _, body := call("GET", "/v1/home/copies", ""); code != 502 || !strings.Contains(body, "update the app") {
		t.Fatalf("older app: %d %s", code, body)
	}
	if code, c, body := call("GET", "/v1/home/copies?icons=1", ""); code != 200 || c.Enter != 4 || c.Router != "Flat" || len(c.Policies) != 0 {
		t.Fatalf("asked for the icons: %d %s", code, body)
	}
	if code, c, body := call("POST", "/v1/home/copies/icons", `{"icons":[1,2,3,4]}`); code != 200 || c.Enter != 4 || c.Problem == "" || c.ID != "" || len(c.Policies) != 0 {
		t.Fatalf("wrong icons: %d %s", code, body)
	}
	// The icons go to the saved router only.
	saved := cfg.Routers
	cfg.Routers = nil
	if code, _, body := call("POST", "/v1/home/copies/icons", `{"icons":[42,62,10,52]}`); code != 502 || !strings.Contains(body, "not saved") {
		t.Fatalf("unsaved router: %d %s", code, body)
	}
	cfg.Routers = saved
	code, c, body := call("POST", "/v1/home/copies/icons", `{"icons":[42,62,10,52]}`)
	if code != 200 || c.Enter != 0 || c.ID == "" || len(c.Policies) != 2 {
		t.Fatalf("right icons: %d %s", code, body)
	}
	// The router gives them once; the chosen ones come from what it gave.
	if code, _, _ := call("POST", "/v1/home/copies", `{"names":["Work"]}`); code != 502 {
		t.Errorf("without the id: %d", code)
	}
	if code, _, body := call("POST", "/v1/home/copies", `{"names":["Work"],"id":"`+c.ID+`"}`); code != 200 || !strings.Contains(body, `"Work"`) || strings.Contains(body, "Streaming") {
		t.Errorf("copy: %d %s", code, body)
	}
	if code, _, body := call("POST", "/v1/home/copies", `{"names":["Work"],"id":"other"}`); code != 502 || !strings.Contains(body, "too long ago") {
		t.Errorf("another id: %d %s", code, body)
	}
	// Closed meanwhile: the next icons are other ones.
	if code, c, body := call("POST", "/v1/home/copies/icons", `{"icons":[42,62,10,52]}`); code != 200 || c.Enter != 4 || !strings.Contains(c.Problem, "copying is closed") {
		t.Errorf("icons after copying closed: %d %s", code, body)
	}
	if code, _, body := call("GET", "/v1/home/copies?icons=1", ""); code != 502 || !strings.Contains(body, "copying is closed") {
		t.Errorf("asked while closed: %d %s", code, body)
	}
	d.copied.forget("other")
	if _, err := d.Copied(c.ID); err != nil {
		t.Errorf("forgot newer policies: %v", err)
	}
	d.copied.forget(c.ID)
	if _, err := d.Copied(c.ID); err == nil {
		t.Error("policies kept after their time")
	}
	f.SetCopyIcons(nil)
}
