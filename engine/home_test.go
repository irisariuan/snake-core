package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/tag"
	"golang.org/x/net/dns/dnsmessage"
)

// markWorld shows the mark a direct connection was opened with.
type markWorld struct{ *world }

func (w markWorld) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	via := "direct"
	if m, ok := tag.From(ctx); ok {
		if m.DSCP != 0 {
			via = fmt.Sprintf("dscp%d", m.DSCP)
		}
		if m.Register != nil {
			if err := m.Register(ctx, network, 40000, dst); err != nil {
				return nil, err
			}
			via = "registered"
		}
	}
	return w.serve(via, network, dst), nil
}

// At home in connected mode the router carries the traffic: connections
// of policies that name a policy of the router are marked for it, the
// device's own tunnels are not used, and the kill switch covers a policy
// the router stopped offering.
func TestHomeRoutes(t *testing.T) {
	at := func(name string) map[string]config.Place {
		return map[string]config.Place{"home": {Action: config.PlaceRouterPolicy, RouterPolicy: name}}
	}
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "tagged", Enabled: true, Tunnels: []string{"tokyo"}, AtRouters: at("Tokyo apps"), CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "registered", Enabled: true, Tunnels: []string{"nyc"}, AtRouters: at("Work"), CIDRs: []string{"198.51.100.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 3, Name: "gone, strict", Enabled: true, Tunnels: []string{"tokyo"}, AtRouters: at("Removed"), CIDRs: []string{"192.0.2.0/25"}, KillSwitch: config.Ptr(true)},
		{ID: 4, Name: "gone, loose", Enabled: true, Tunnels: []string{"tokyo"}, AtRouters: at("Removed"), CIDRs: []string{"192.0.2.128/25"}},
		{ID: 5, Name: "device only", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"100.64.0.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 6, Name: "blocked", Enabled: true, Action: config.ActionBlock, CIDRs: []string{"100.64.1.0/24"}},
		{ID: 7, Name: "own tunnel at home", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"100.64.2.0/24"},
			AtRouters: map[string]config.Place{"home": {Action: config.ActionTunnel}}},
		{ID: 8, Name: "direct away, block at home", Enabled: true, Action: config.ActionDirect, CIDRs: []string{"100.64.3.0/24"},
			AtRouters: map[string]config.Place{"home": {Action: config.ActionBlock}}},
	}, func(c *config.Config) {
		c.Mode = config.ModeConnected
		c.Routers = []config.Router{{Key: "home", Name: "Home"}}
	})
	r.e.plat = markWorld{r.w}
	want := func(dst, say string) {
		t.Helper()
		got, err := r.get(t, dst)
		if say == "" {
			if err == nil {
				t.Errorf("%s: connected (%q), want a refusal", dst, got)
			}
			return
		}
		if err != nil || got != say+":"+dst {
			t.Errorf("%s: %q %v, want %q", dst, got, err, say+":"+dst)
		}
	}
	// Away: the device's own tunnels.
	want("203.0.113.1:443", "tokyo")
	want("198.51.100.1:443", "nyc")
	want("192.0.2.1:443", "tokyo")
	want("100.64.0.1:443", "nyc")
	want("8.8.8.8:443", "direct")

	var registered []string
	r.e.SetHome("home", map[string]RouterRoute{
		"Tokyo apps": {Name: "Tokyo apps", Mark: func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: 27}, nil }},
		"Work": {Name: "Work", Mark: func(dst netip.AddrPort) (tag.Mark, error) {
			if dst.Addr() == netip.MustParseAddr("198.51.100.99") {
				return tag.Mark{}, errors.New("cannot be registered")
			}
			return tag.Mark{Register: func(_ context.Context, proto string, port int, to netip.AddrPort) error {
				registered = append(registered, fmt.Sprintf("%s %d %s", proto, port, to))
				return nil
			}}, nil
		}},
	})
	since := newest(r.e)
	want("203.0.113.1:443", "dscp27")
	if rec := last(t, r.e, since, "203.0.113.1:443"); rec.Via != "router:Tokyo apps" || rec.Error != "" {
		t.Errorf("record of a tagged connection: %+v", rec)
	}
	want("198.51.100.1:443", "registered")
	if len(registered) != 1 || registered[0] != "tcp 40000 198.51.100.1:443" {
		t.Errorf("registered: %v", registered)
	}
	want("198.51.100.99:443", "") // the mark could not be made: refused, not sent unmarked
	since = newest(r.e)
	want("192.0.2.1:443", "") // router's policy gone, kill switch on
	if rec := last(t, r.e, since, "192.0.2.1:443"); rec.Via != "block" || rec.Error == "" {
		t.Errorf("record of a connection whose router policy is gone: %+v", rec)
	}
	want("192.0.2.129:443", "direct") // router's policy gone, kill switch off
	want("100.64.0.1:443", "direct")  // no router policy named: the router routes by itself
	want("100.64.1.1:443", "")        // a block policy blocks everywhere
	want("100.64.2.1:443", "nyc")     // its own tunnel, chosen for this router
	want("100.64.3.1:443", "")        // blocked here only
	want("8.8.8.8:443", "direct")

	// Away again.
	r.e.SetHome("", nil)
	want("203.0.113.1:443", "tokyo")
	want("100.64.0.1:443", "nyc")
	want("100.64.3.1:443", "direct")
}

// A lookup the router answers (at home, for a policy that hands its
// traffic to a policy of the router) or one for a blocked app still goes
// out directly, but the record keeps the app's policy: the Activity list
// showed such lookups as "no policy".
func TestRedirectedLookupsKeepPolicy(t *testing.T) {
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "apps via router", Enabled: true, Tunnels: []string{"tokyo"}, Apps: []string{"children:/Applications/Term.app"},
			AtRouters: map[string]config.Place{"home": {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}},
		{ID: 2, Name: "no telemetry", Enabled: true, Action: config.ActionBlock, Apps: []string{"name:telemetryd"}},
	}, func(c *config.Config) {
		c.Mode = config.ModeConnected
		c.Routers = []config.Router{{Key: "home", Name: "Home"}}
	})
	child := config.App{PID: 42, Path: "/usr/bin/curl", Parents: []string{"/bin/zsh", "/Applications/Term.app/Contents/MacOS/Term"}}
	plat := &switchApp{world: r.w, app: child}
	r.e.plat = plat
	r.e.SetHome("home", map[string]RouterRoute{
		"Tokyo apps": {Name: "Tokyo apps", Mark: func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: 27}, nil }},
	})
	check := func(name, policy string) {
		t.Helper()
		since := newest(r.e)
		if rc, _ := tcpLookup(t, r, "8.8.8.8:53", name); rc != dnsmessage.RCodeSuccess {
			t.Fatalf("%s: rcode %v", name, rc)
		}
		rec := last(t, r.e, since, name)
		if !rec.Lookup || rec.Via != "direct" || !rec.Verdict.Matched || rec.Verdict.PolicyName != policy {
			t.Errorf("%s: record %+v, want policy %q asked directly", name, rec, policy)
		}
	}
	r.w.dns["a.example"] = []string{"192.0.2.1"}
	check("a.example", "apps via router")
	plat.app = config.App{PID: 7, Path: "/usr/libexec/telemetryd"}
	check("a.example", "no telemetry")
}

// switchApp answers the same app for every connection.
type switchApp struct {
	*world
	app config.App
}

func (w *switchApp) App(string, netip.AddrPort, netip.AddrPort) config.App { return w.app }

// A connection made while the network is being looked at again waits
// for the answer instead of being decided as away from home.
func TestAwaitHome(t *testing.T) {
	old := HomeWait
	HomeWait = 5 * time.Second
	defer func() { HomeWait = old }()
	e := New(nil)
	e.AwaitHome()
	done := make(chan time.Duration, 1)
	start := time.Now()
	go func() {
		e.planWait(decide.Flow{})
		done <- time.Since(start)
	}()
	select {
	case <-done:
		t.Fatal("decided before the network was known")
	case <-time.After(150 * time.Millisecond):
	}
	e.SetHome("", nil)
	select {
	case d := <-done:
		if d > 2*time.Second {
			t.Fatalf("waited %v after the answer", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still waiting after the answer")
	}
	// With no answer the wait ends by itself.
	HomeWait = 100 * time.Millisecond
	e.AwaitHome()
	start = time.Now()
	e.planWait(decide.Flow{})
	if d := time.Since(start); d < 80*time.Millisecond || d > time.Second {
		t.Fatalf("waited %v without an answer, want about 100ms", d)
	}
}
