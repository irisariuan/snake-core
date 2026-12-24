package engine

import (
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
)

const sharedAddr = "203.0.113.50"

// sharedRig is a policy for site.example with a kill switch, and names that
// all lead to sharedAddr.
func sharedRig(t *testing.T, more ...config.Policy) *rig {
	t.Helper()
	r := newRig(t, append([]config.Policy{
		{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"site.example", "www.netflix.com"}, KillSwitch: config.Ptr(true)},
	}, more...))
	for _, n := range []string{"site.example", "www.netflix.com", "other.example", "weak.example", "direct.example", "bad.example"} {
		r.w.dns[n] = []string{sharedAddr}
	}
	return r
}

// A site keeps its tunnel when another one at its address is looked up.
func TestSharedAddressKeepsTunnel(t *testing.T) {
	const web, plain = sharedAddr + ":443", sharedAddr + ":80"
	r := sharedRig(t)
	r.lookup(t, "site.example")
	r.lookup(t, "other.example")
	since := newest(r.e)
	if got, err := r.hello(t, web, "site.example"); got != "tokyo:"+web {
		t.Errorf("the site: %q %v", got, err)
	}
	if rec := last(t, r.e, since, web); rec.Name != "site.example" || rec.Verdict.PolicyName != "Site" {
		t.Errorf("record: %+v", rec)
	}
	since = newest(r.e)
	if got, err := r.hello(t, web, "other.example"); got != "direct:"+web {
		t.Errorf("the other one: %q %v", got, err)
	}
	if rec := last(t, r.e, since, web); rec.Name != "other.example" {
		t.Errorf("record: %+v", rec)
	}
	// Which site it is for is not said: the name of the company that
	// carries them, none at all, another port.
	if got, err := r.hello(t, web, "carrier.example"); got != "tokyo:"+web {
		t.Errorf("a name nobody looked up: %q %v", got, err)
	}
	if got, err := r.get(t, web); got != "tokyo:"+web {
		t.Errorf("no name: %q %v", got, err)
	}
	if got, err := r.get(t, plain); got != "tokyo:"+plain {
		t.Errorf("port 80: %q %v", got, err)
	}
	// The kill switch.
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	for _, name := range []string{"site.example", "carrier.example"} {
		if got, _ := r.hello(t, web, name); got != "" {
			t.Errorf("%s with the tunnel down: %q", name, got)
		}
	}
	if got, _ := r.get(t, plain); got != "" {
		t.Errorf("port 80 with the tunnel down: %q", got)
	}
	if got, err := r.hello(t, web, "other.example"); got != "direct:"+web {
		t.Errorf("the other one with the tunnel down: %q %v", got, err)
	}
}

func TestSharedAddressQUIC(t *testing.T) {
	r := sharedRig(t)
	r.lookup(t, "www.netflix.com")
	r.lookup(t, "other.example")
	for _, first := range []string{quicInitial(t), "\x40" + strings.Repeat("x", 40)} { // the second says no name
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(sharedAddr+":443"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, first)
		b := make([]byte, 4096)
		if n, err := c.Read(b); err != nil || !strings.HasPrefix(string(b[:n]), "tokyo:") {
			t.Errorf("%.20q %v", b[:n], err)
		}
	}
}

// Through the network extension: a name it gives is the one that counts.
func TestSharedAddressFlow(t *testing.T) {
	const dst = sharedAddr + ":80"
	r := sharedRig(t)
	r.lookup(t, "site.example")
	r.lookup(t, "other.example")
	for name, want := range map[string]string{"": "tokyo", "site.example": "tokyo", "other.example": "direct"} {
		since := newest(r.e)
		r.e.Flow(config.App{}, name, netip.MustParseAddrPort(dst), func() (net.Conn, error) {
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() {})
		if rec := last(t, r.e, since, dst); rec.Via != want {
			t.Errorf("%q: %+v", name, rec)
		}
	}
}

func TestSharedAddressNames(t *testing.T) {
	addr := netip.MustParseAddr(sharedAddr)
	pols := []config.Policy{
		{ID: 2, Name: "Weak", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"weak.example"}},
		{ID: 3, Name: "Direct", Enabled: true, Action: config.ActionDirect, Domains: []string{"direct.example"}},
		{ID: 4, Name: "Bad", Enabled: true, Action: config.ActionBlock, Domains: []string{"bad.example"}},
	}
	for _, c := range []struct {
		looked string // in this order
		want   string
		shared bool
	}{
		{"other.example site.example", "site.example", false},
		{"site.example other.example", "site.example", true},
		{"site.example direct.example", "site.example", true},
		{"weak.example other.example", "weak.example", true},
		// A kill switch goes before a tunnel without one.
		{"site.example weak.example other.example", "site.example", true},
		// Both have a tunnel: the last one, as ever.
		{"site.example weak.example", "weak.example", false},
		// A blocked site does not take the others with it.
		{"bad.example other.example", "other.example", false},
		{"site.example bad.example", "bad.example", false},
		{"direct.example other.example", "other.example", false},
	} {
		r := sharedRig(t, pols...)
		for _, n := range strings.Fields(c.looked) {
			r.lookup(t, n)
		}
		if got, shared := r.e.namesOf(config.App{}, addr); len(got) == 0 || got[0] != c.want || shared != c.shared {
			t.Errorf("%s: %v %v", c.looked, got, shared)
		}
	}
	// Without its tunnel and with no kill switch, weak.example goes out
	// directly too: the one that never does counts.
	r := sharedRig(t, pols...)
	r.lookup(t, "site.example")
	r.lookup(t, "weak.example")
	r.e.SetTunnels(map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo"}})
	if got, shared := r.e.namesOf(config.App{}, addr); got[0] != "site.example" || !shared {
		t.Errorf("no tunnel: %v %v", got, shared)
	}
	// A pause ends it, and so do the rules.
	r.e.SetPause(Pause{On: true})
	if got, shared := r.e.namesOf(config.App{}, addr); shared {
		t.Errorf("paused: %v", got)
	}
	r.e.SetPause(Pause{})
	r.e.Set(decide.New(config.Default(), nil), nil)
	if got, shared := r.e.namesOf(config.App{}, addr); shared || got[0] != "weak.example" {
		t.Errorf("no rules: %v %v", got, shared)
	}
}

// While the network is looked at, the place is the one from before: at home
// the policy leaves its connections to the router.
func TestSharedAddressAwaitsHome(t *testing.T) {
	r := newRigWith(t, []config.Policy{{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"site.example"},
		KillSwitch: config.Ptr(true), AtRouters: map[string]config.Place{"H": {Action: config.PlaceRouterDecides}}}},
		func(c *config.Config) { c.Routers = []config.Router{{Key: "H", Name: "Home"}} })
	r.w.dns["site.example"], r.w.dns["other.example"] = []string{sharedAddr}, []string{sharedAddr}
	r.lookup(t, "site.example")
	r.lookup(t, "other.example")
	r.e.SetHome("H", nil)
	if got, err := r.get(t, sharedAddr+":80"); got != "direct:"+sharedAddr+":80" {
		t.Errorf("at home: %q %v", got, err)
	}
	r.e.AwaitHome()
	time.AfterFunc(100*time.Millisecond, func() { r.e.SetHome("", nil) })
	if got, err := r.get(t, sharedAddr+":80"); got != "tokyo:"+sharedAddr+":80" {
		t.Errorf("left home: %q %v", got, err)
	}
}

func BenchmarkSharedAddress(b *testing.B) {
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	var domains []string
	for i := range 1000 {
		domains = append(domains, "s"+strings.Repeat("x", i%40)+string(rune('a'+i%26))+".example")
	}
	c.Policies = []config.Policy{{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"tokyo"}, Domains: slices.Compact(domains)}}
	e := New(&world{})
	e.Set(decide.New(c, nil), nil)
	addr := netip.MustParseAddr(sharedAddr)
	for i := range othersMax + 1 {
		e.names.add(addr, []string{"n" + strings.Repeat("y", i) + ".example"}, time.Hour)
	}
	for b.Loop() {
		e.namesOf(config.App{}, addr)
	}
}
