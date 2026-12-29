package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/pass"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// through sends requests to a handler, as from the tunnel address of a
// server's session with the next one.
type through struct{ h http.Handler }

func (t through) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.RemoteAddr = "10.99.0.2:1"
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, r)
	return w.Result(), nil
}

// chain is a server a that passes traffic on to a server b, both with a real
// pass service in front; b's passes let the device in at a stand-in.
type chain struct {
	a, b *snakeytest.Server

	mu   sync.Mutex
	last string // the pass alive at b
	n    int
	off  bool // b gives a no passes
}

func (c *chain) next(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch r.URL.Path {
	case pass.PathIssue:
		if c.off {
			w.WriteHeader(403)
			io.WriteString(w, `{"error":"passes are off"}`)
			return
		}
		var q pass.Request
		json.NewDecoder(r.Body).Decode(&q)
		c.n++
		id := fmt.Sprintf("pass-%d-0123456789abcdef", c.n)
		if _, err := c.b.Pass(id, q.Pin, q.MambaKey); err != nil {
			w.WriteHeader(500)
			return
		}
		c.last = id
		json.NewEncoder(w).Encode(pass.Issued{ID: id, UseBy: time.Now().Add(time.Minute), LeaseSeconds: 60, GraceSeconds: 10})
	case pass.PathRenew:
		json.NewEncoder(w).Encode(map[string]any{"renewed": []string{c.last}})
	case pass.PathPath:
		json.NewEncoder(w).Encode(map[string]any{"path": []pass.PathHop{{Name: "Tokyo", Kind: "server", Asker: "a", Passes: !c.off, End: pass.WhyLast}}})
	default:
		w.WriteHeader(204)
	}
}

func newChain(t *testing.T) *chain {
	t.Helper()
	c := &chain{}
	for i, s := range []**snakeytest.Server{&c.a, &c.b} {
		srv, err := snakeytest.Start()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		*s = srv
		if err := srv.Serve(8080, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, []string{"a", "b"}[i]) })); err != nil {
			t.Fatal(err)
		}
	}
	svc := &pass.Service{Name: "Home", Kind: "router",
		Book: pass.NewBook(pass.Config{Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}}),
		Who: func(netip.Addr) (auth.Device, tunnel.Params, bool, bool) {
			return auth.Device{Name: "phone"}, tunnel.Params{}, true, true
		},
		Next: func(auth.Device) (*pass.Onward, error) {
			return &pass.Onward{Name: "b", Client: &pass.Client{Gateway: snakeytest.Gateway, HTTP: &http.Client{Transport: through{http.HandlerFunc(c.next)}}},
				Token: c.b.Token(),
				// The device's own server keeps its second address.
				Rule: hop.Rule{Own: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}}}, nil
		}}
	if err := c.a.Serve(pass.DefaultPort, svc.Handler()); err != nil {
		t.Fatal(err)
	}
	return c
}

// who says which server answers a new connection through the tunnel.
func who(t *testing.T, tun engine.Tunnel) string {
	t.Helper()
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: tun.DialContext, DisableKeepAlives: true}}
	resp, err := hc.Get("http://" + snakeytest.Gateway.String() + ":8080/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not " + what)
		}
	}
}

func TestFastHop(t *testing.T) {
	min, again := directRetryMin, directAgain
	directRetryMin, directAgain = 100*time.Millisecond, 50*time.Millisecond
	defer func() { directRetryMin, directAgain = min, again }()
	c := newChain(t)
	conf, err := snakey.Import(c.a.Invite, "phone")
	if err != nil {
		t.Fatal(err)
	}
	c.a.Allow(conf.Pin)
	c.a.AllowMamba(conf.Pin, conf.MambaPub())
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "snk", Name: "To home", Type: config.TypeSnakey, Enabled: true, Conf: conf.Text()}}
	cfg.UseExits, cfg.ExitsKnown = true, true
	cfg.Exits = []config.Exit{{ID: "out", Name: "Out", Tunnels: []string{"snk"}}, {ID: "spare", Name: "Spare", Tunnels: []string{"snk"}}, {ID: "home", Name: "Home", Tunnels: []string{"snk"}, KillSwitch: true}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "all", Enabled: true, Exit: "out", CIDRs: []string{"10.99.0.0/24"}}}
	d := &Daemon{sys: fakeSys{}, eng: engine.New(fakeSys{}), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1), path: t.TempDir() + "/config.json"}
	set := func(fast bool) snakeyTunnel {
		t.Helper()
		next := *cfg
		next.Tunnels = slices.Clone(cfg.Tunnels)
		next.Tunnels[0].FastHop = fast
		if err := d.SetConfig(&next); err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.tunnels["snk"].(snakeyTunnel)
	}
	defer d.apply(config.Default())
	path := func() Path {
		t.Helper()
		p, err := d.Path(t.Context(), 1)
		if err != nil || len(p.Hops) != 2 {
			t.Fatalf("%v %+v", err, p)
		}
		if same, err := d.TunnelPath(t.Context(), "snk"); err != nil || len(same.Hops) != 2 || same.Hops[1].State != p.Hops[1].State {
			t.Errorf("of the tunnel: %v %+v", err, same)
		}
		if same, err := d.ExitPath(t.Context(), "out"); err != nil || same.Text != p.Text || len(same.Hops) != 2 || same.Hops[1].State != p.Hops[1].State {
			t.Errorf("of the exit: %v %+v", err, same)
		}
		return p
	}

	// Off: the chain, and the path says it could be skipped.
	tun := set(false)
	if tun.fast != nil || who(t, tun) != "a" {
		t.Error("fast hop without the setting")
	}
	p := path()
	if h := p.Hops[0]; h.Kind != "router" || h.Name != "Home" || h.State != HopPassed || !h.CanSkip || h.MS <= 0 || h.Protocol == "" || len(h.Notes) != 1 {
		t.Errorf("%+v", h)
	}
	if h := p.Hops[1]; h.Kind != "server" || h.Name != "Tokyo" || h.State != HopPassed || h.CanSkip || h.Notes != nil {
		t.Errorf("%+v", h)
	}

	// No policy goes through this one, but its tunnel runs for another.
	if p, err := d.ExitPath(t.Context(), "spare"); err != nil || !strings.HasPrefix(p.Text, "No policy that is on") || len(p.Hops) != 2 {
		t.Errorf("an exit that is not used: %v %+v", err, p)
	}

	// On: new connections go straight to b.
	tun = set(true)
	eventually(t, "straight to b", func() bool { return tun.fast.Has(snakeytest.Gateway) })
	if got := who(t, tun); got != "b" {
		t.Errorf("ended at %s", got)
	}
	if tun.fast.Has(netip.MustParseAddr("10.99.0.3")) {
		t.Error("what the first server keeps to itself goes past it")
	}
	if rx, _, _ := tun.counters(); rx == 0 {
		t.Error("nothing counted")
	}
	// The first server is gone, but the straight session carries on.
	alone := snakeyTunnel{Tunnel: new(snakey.Tunnel), fast: tun.fast}
	if _, _, seen := alone.counters(); seen.IsZero() || alone.Problem() != "" {
		t.Errorf("the straight session does not count: %v %q", seen, alone.Problem())
	}
	alone.fast = nil
	if _, _, seen := alone.counters(); !seen.IsZero() || alone.Problem() == "" {
		t.Errorf("connected without a session: %v", seen)
	}
	p = path()
	if a, b := p.Hops[0], p.Hops[1]; a.State != HopSkipped || a.Notes != nil || b.State != HopStraight || b.MS <= 0 || b.Protocol == "" {
		t.Errorf("%+v", p.Hops)
	}

	// The session ends, and b gives no passes any more: the chain again.
	c.mu.Lock()
	c.off = true
	c.last = "" // the pass is over
	c.mu.Unlock()
	tun.fast.stop()
	tun = set(true)
	eventually(t, "refused", func() bool {
		tun.fast.mu.Lock()
		defer tun.fast.mu.Unlock()
		return tun.fast.err != ""
	})
	if got := who(t, tun); got != "a" {
		t.Errorf("ended at %s", got)
	}
	time.Sleep(5100 * time.Millisecond) // a keeps b's answer that long
	p = path()
	if a, b := p.Hops[0], p.Hops[1]; a.CanSkip || a.State != HopPassed || b.State != HopPassed ||
		!slices.Equal(b.Notes, []string{"This device cannot connect straight to it: passes are off here for “a”."}) {
		t.Errorf("%+v", p.Hops)
	}

	// Without a network nothing is asked.
	d.setOffline(true)
	eventually(t, "idle", func() bool {
		tun.fast.mu.Lock()
		defer tun.fast.mu.Unlock()
		return tun.fast.err == errOffline.Error()
	})
	if p, err := d.TunnelPath(t.Context(), "snk"); err != nil || len(p.Hops) != 0 || p.Text != snakey.OfflineProblem {
		t.Errorf("offline: %v %+v", err, p)
	}
	if p, err := d.ExitPath(t.Context(), "out"); err != nil || len(p.Hops) != 0 {
		t.Errorf("the exit, offline: %v %+v", err, p)
	}
	c.mu.Lock()
	c.off = false
	c.mu.Unlock()
	d.setOffline(false)
	eventually(t, "straight again", func() bool { return tun.fast.Has(snakeytest.Gateway) })
}

func init() { passLoopback = true } // the servers of the tests

func TestServerHops(t *testing.T) {
	path := func(passes ...bool) (out []pass.PathHop) {
		for i, p := range passes {
			out = append(out, pass.PathHop{Name: string(rune('a' + i)), Asker: string(rune('a' + i - 1)), Passes: p})
		}
		out[len(out)-1].End = pass.WhyLast
		return out
	}
	show := func(hops []PathHop) string {
		var b strings.Builder
		for _, h := range hops {
			fmt.Fprintf(&b, "%s %s", h.Name, h.State)
			if h.CanSkip {
				b.WriteString(" can")
			}
			for _, n := range h.Notes {
				b.WriteString(" | " + n)
			}
			b.WriteString("\n")
		}
		return strings.TrimSpace(b.String())
	}
	none, trying := ownSession{at: -1}, ownSession{at: -1, on: true, trouble: "it did not answer"}
	for _, c := range []struct {
		servers []pass.PathHop
		own     ownSession
		behind  bool
		fast    bool
		want    string
	}{
		{path(true, true, true), ownSession{at: 2, on: true}, false, true, "a skipped\nb skipped\nc straight"},
		{path(true, true, true), ownSession{at: 1, on: true, fell: true}, false, true,
			"a skipped\nb straight\nc passed | It cannot be reached straight from here, so the servers before it pass traffic on."},
		{path(true, true, true), ownSession{at: 1, on: true}, false, true,
			"a skipped\nb straight\nc passed | This device tries to connect straight to it when it next asks for a pass."},
		{path(true), ownSession{at: 2, on: true}, false, true, "a skipped\nserver straight"},
		{path(true, true, false), ownSession{at: 1, on: true}, false, true,
			"a skipped\nb straight\nc passed | This device cannot connect straight to it: passes are off here for “b”."},
		{path(true, true), none, false, false, "a passed can | Fast hop can skip it. It is off for this tunnel.\nb passed"},
		{path(true, true), trying, false, true, "a passed can\nb passed | Not connected straight to it yet: it did not answer"},
		{path(false, true), none, false, true, "a passed | It cannot be skipped: passes are off here for “`”.\nb passed"},
		{path(false), none, false, true, "a passed"},
		{path(true), trying, true, true, "a passed | Not connected straight to it yet: it did not answer"},
		{path(true, true), ownSession{at: 1, on: true}, true, true, "a skipped\nb straight"},
	} {
		if got := show(serverHops(c.servers, c.own, pass.Reach(c.servers), c.behind, c.fast)); got != c.want {
			t.Errorf("got\n%s\nwant\n%s", got, c.want)
		}
	}
	if got := show(serverHops(path(false, true), none, -1, true, true)); got != "a passed | This device cannot connect straight to it: passes are off here for “`”.\nb passed" {
		t.Error(got)
	}
}

func TestRouterPath(t *testing.T) {
	info := router.Info{Policies: []router.Policy{{ID: 4, Name: "Tokyo", Tag: 8, Active: "skx1"}}, Path: true}
	f, err := routertest.Start(info)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d := &Daemon{logf: t.Logf}
	saved := config.Router{Key: f.PublicKey(), Name: "Flat"}
	ask := func(info router.Info) string {
		t.Helper()
		hops := d.routerPath(t.Context(), saved, config.Place{RouterPolicy: "Tokyo"}, false, router.New(f.Addr(), fakeSys{}.DialDirect), info)
		b, _ := json.Marshal(hops)
		return string(b)
	}
	var give router.Path
	f.SetPath(func(id int) router.Path {
		if id != 4 {
			t.Errorf("policy %d", id)
		}
		return give
	})
	for _, c := range []struct {
		path router.Path
		want []string
	}{
		{router.Path{Why: router.PathNoTunnel}, []string{"No tunnel of its policy works"}},
		{router.Path{Why: router.PathOther, Kind: "wireguard", Name: "WG"}, []string{"no snakey server", `"kind":"wireguard","name":"WG"`}},
		{router.Path{Why: router.PathDevices, Kind: "snakey"}, []string{"limited to some devices"}},
		{router.Path{Kind: "snakey", Name: "Tokyo", Servers: []pass.PathHop{{Name: "t1", Passes: true}, {Name: "t2\x1b[2J", Asker: "t1"}}},
			[]string{`"name":"Flat","state":"passed","can_skip":true`, `"name":"t2[2J"`, "passes are off here for “t1”"}},
		{router.Path{Kind: "snakey", Name: "Tokyo", Servers: []pass.PathHop{{Asker: "flat"}}},
			[]string{`"name":"Flat","state":"passed"}`, `"name":"Tokyo"`, "passes are off here for “flat”"}},
		{router.Path{Kind: "snakey", Why: router.PathClash, Name: "Tokyo", End: "clash"}, []string{"the same address", `"name":"Tokyo"`}},
	} {
		give = c.path
		got := ask(info)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v: no %s in %s", c.path, w, got)
			}
		}
	}
	if got := ask(router.Info{Policies: info.Policies}); !strings.Contains(got, "older version") {
		t.Error(got)
	}
	if got := ask(router.Info{Path: true}); !strings.Contains(got, "does not offer the policy") {
		t.Error(got)
	}
	// Another router answers in its place.
	saved.Key = "AAAA"
	if got := ask(info); !strings.Contains(got, "not from the expected router") {
		t.Error(got)
	}
}

// A network change or a loss of the network while a session is being made:
// it is not used, and the try says nothing about the server.
func TestDirectMovedWhileConnecting(t *testing.T) {
	for name, change := range map[string]func(p *directPath){
		"another network": func(p *directPath) { p.moved() },
		"a short loss":    func(p *directPath) { p.setOffline(true); p.setOffline(false) },
		"offline":         func(p *directPath) { p.setOffline(true) },
	} {
		p := &directPath{kick: make(chan struct{}, 1)}
		moves := p.moveCount()
		change(p)
		if p.adopt(&snakey.Tunnel{}, moves) || p.current() != nil {
			t.Error(name, "a session of the network before is used")
		}
	}
	p := &directPath{kick: make(chan struct{}, 1)}
	p.setOffline(false)
	if !p.adopt(&snakey.Tunnel{}, p.moveCount()) || p.current() == nil {
		t.Error("a session is not used")
	}
	// It moved while a pass for a server in the middle was asked for: the
	// last one can be tried again.
	p = &directPath{kick: make(chan struct{}, 1), fell: true}
	p.moved()
	if p.adopt(&snakey.Tunnel{}, p.moveCount()) {
		t.Error("the old pass is used on a new network")
	}
}

func TestPassAddress(t *testing.T) {
	passLoopback = false
	defer func() { passLoopback = true }()
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Leak: config.Leak{DNSServer: "9.9.9.9"}}}
	d := &Daemon{cfg: cfg}
	for a, ok := range map[string]bool{"203.0.113.7": true, "127.0.0.1": false, "198.18.0.2": false, "198.18.0.1": false, "fd53:6e61:6b65::2": false, "192.168.1.4": true, "1.1.1.1": false, "9.9.9.9": false, "::ffff:9.9.9.9": false, "0.0.0.0": false, "224.0.0.1": false} {
		if err := d.passAddress(netip.MustParseAddr(a)); (err == nil) != ok {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// The exit of the profile that runs counts, not the policy's own.
func TestExitPath(t *testing.T) {
	cfg := config.Default()
	cfg.UseExits = true
	cfg.Tunnels = []config.Tunnel{{ID: "a", Name: "A", Type: config.TypeWireGuard, Enabled: true}}
	cfg.Routers = []config.Router{{Key: "k", Name: "Flat", Tunnel: "a"}}
	cfg.Exits = []config.Exit{{ID: "x", Name: "X", Tunnels: []string{"a"}, KillSwitch: true}, {ID: "y", Name: "Y", Tunnels: []string{"a"}},
		{ID: "r", Name: "R", Kind: config.ExitRouter, Router: "k", Fallback: config.FallbackBlock}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Exit: "x"}, {ID: 2, Name: "q", Enabled: true, Exit: config.ExitDirect}, {ID: 3, Name: "r", Enabled: true, Exit: "r"}}
	cfg.Profiles = []config.Profile{{ID: 1, Name: "Out", Policies: []int{1, 3}, Exits: map[int]string{1: "y"}}}
	d := &Daemon{cfg: cfg, eng: engine.New(fakeSys{}), logf: t.Logf}
	const unused = "No policy that is on goes through this exit now."
	check := func(id, text string, hops int) {
		t.Helper()
		if p, err := d.ExitPath(t.Context(), id); err != nil || p.Text != text || p.Hops == nil || len(p.Hops) != hops {
			t.Errorf("%s: %v %+v", id, err, p)
		}
	}
	check("x", "Blocked: no tunnel is up", 0) // without a profile picked, the default one
	cfg.ProfilePick = 1
	check("x", unused, 0)
	check("y", "Not tunnelled: no tunnel is up", 0)
	check(config.ExitDirect, unused, 0)
	check("r", "Blocked: no tunnel is up", 0)
	d.tunnels = map[string]running{"a": deafTunnel{}}
	check("y", "Connected to tunnel “A”", 1)
	check("x", unused, 1)
	// The router's own rules go on from there.
	check("r", "Connected through router “Flat”", 1)
	if _, err := d.ExitPath(t.Context(), "gone"); err == nil {
		t.Error("the path of no exit")
	}
	d.eng.SetPause(engine.Pause{On: true})
	check("y", "Paused", 0)
}

func TestPathAPI(t *testing.T) {
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "t", Name: "T", Type: config.TypeWireGuard}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, CIDRs: []string{"10.0.0.0/8"}}}
	_, call := controlDaemon(t, cfg)
	for q, want := range map[string]int{"policy=1": 200, "policy=2": 404, "policy=x": 404, "": 404, "tunnel=t": 200, "tunnel=u": 404, "exit=direct": 200, "exit=x": 404} {
		if code, body := call("GET", "/v1/path?"+q, ""); code != want {
			t.Errorf("%q: %d %s", q, code, body)
		}
	}
	if _, body := call("GET", "/v1/path?policy=1", ""); !strings.Contains(body, `"hops":[]`) || !strings.Contains(body, `"text":"`) {
		t.Error(body)
	}
	// Devices that manage this computer may ask too.
	w := httptest.NewRecorder()
	controlled(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, httptest.NewRequest("GET", "/v1/path?policy=1", nil))
	if w.Code != 204 {
		t.Errorf("a controller gets %d", w.Code)
	}
}
