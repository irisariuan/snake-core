package engine

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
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

// A flow that names no site is not taken for the program's latest one that
// did, when it goes on.
func TestSharedAddressQUICGoesOn(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"site.example"}, KillSwitch: config.Ptr(true)}})
	r.e.UDPIdle = 200 * time.Millisecond
	r.w.dns["site.example"], r.w.dns["www.netflix.com"] = []string{sharedAddr}, []string{sharedAddr}
	r.lookup(t, "site.example")
	r.lookup(t, "www.netflix.com")
	open := func() net.Conn {
		c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(sharedAddr+":443"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	say := func(c net.Conn, what, want string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, what)
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if via, _, _ := strings.Cut(string(b[:n]), ":"); err != nil || via != want {
			t.Errorf("%q %v, want %s", via, err, want)
		}
	}
	nameless := "\x40" + strings.Repeat("x", 40)
	hidden, named := open(), open()
	say(hidden, nameless, "tokyo")
	say(named, quicInitial(t), "direct")
	time.Sleep(time.Second) // both flows end
	say(hidden, nameless, "tokyo")
	say(named, nameless, "direct")
}

// A site with an exception from a policy that refuses IPv6 is not refused
// for sharing its address.
func TestSharedAddressIPv6Exception(t *testing.T) {
	const dst = "[2001:db8::50]:443"
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "Except", Enabled: true, Action: config.ActionDirect, Domains: []string{"other.example"}},
		{ID: 2, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, KillSwitch: config.Ptr(true), Leak: config.Leak{IPv6: config.LeakIPv6Block}},
	})
	to := netip.MustParseAddrPort(dst)
	r.e.names.add(to.Addr(), []string{"third.example"}, time.Hour)
	r.e.names.add(to.Addr(), []string{"other.example"}, time.Hour)
	for _, c := range []struct{ name, via string }{{"other.example", "direct"}, {"third.example", "block"}} {
		since := newest(r.e)
		chain, shared := r.e.namesOf(config.App{}, "tcp", to)
		if !shared {
			t.Fatal("not shared")
		}
		r.e.tcp(config.App{}, chain, shared, to, func() (net.Conn, error) {
			a, b := net.Pipe()
			go tls.Client(writeOnly{a}, &tls.Config{ServerName: c.name, InsecureSkipVerify: true}).Handshake()
			go func() {
				io.Copy(io.Discard, a)
				a.Close()
			}()
			return b, nil
		}, func() {})
		if rec := last(t, r.e, since, dst); rec.Via != c.via || rec.Name != c.name {
			t.Errorf("%s: %+v", c.name, rec)
		}
	}
}

// Two sites that redirect: rules lead to one address.
func TestSharedAddressRedirects(t *testing.T) {
	const web, plain = "192.0.2.80:443", "192.0.2.80:80"
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true), Domains: []string{"redirect:old.example;to:new.example"}},
		{ID: 2, Name: "direct", Enabled: true, Action: config.ActionDirect, Domains: []string{"redirect:old2.example;to:new.example", "new.example"}},
	})
	r.w.dns["new.example"] = []string{"192.0.2.80"}
	r.lookup(t, "old.example")
	for _, other := range []string{"old2.example", "new.example"} {
		r.lookup(t, other)
		if got, err := r.get(t, plain); got != "tokyo:"+plain {
			t.Errorf("%s: %q %v", other, got, err)
		}
		if got, err := r.hello(t, web, "old.example"); got != "tokyo:"+web {
			t.Errorf("%s: old.example: %q %v", other, got, err)
		}
		if got, err := r.hello(t, web, other); got != "direct:"+web {
			t.Errorf("%s itself: %q %v", other, got, err)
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
	addr := netip.MustParseAddrPort(sharedAddr + ":80")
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
		{"site.example weak.example", "site.example", true},
		// Both have the same: the last one, as ever.
		{"weak.example site.example", "site.example", false},
		{"site.example www.netflix.com", "www.netflix.com", false},
		// A blocked site does not take the others with it.
		{"bad.example other.example", "other.example", false},
		{"site.example bad.example", "bad.example", false},
		{"direct.example other.example", "other.example", false},
	} {
		r := sharedRig(t, pols...)
		for _, n := range strings.Fields(c.looked) {
			r.lookup(t, n)
		}
		if got, shared := r.e.namesOf(config.App{}, "tcp", addr); len(got) == 0 || got[0] != c.want || shared != c.shared {
			t.Errorf("%s: %v %v", c.looked, got, shared)
		}
	}
	r := sharedRig(t, pols...)
	r.lookup(t, "site.example")
	r.lookup(t, "weak.example")
	// A pause ends it, and so do the rules.
	r.e.SetPause(Pause{On: true})
	if got, shared := r.e.namesOf(config.App{}, "tcp", addr); shared {
		t.Errorf("paused: %v", got)
	}
	r.e.SetPause(Pause{})
	r.e.Set(decide.New(config.Default(), nil), nil)
	if got, shared := r.e.namesOf(config.App{}, "tcp", addr); shared || got[0] != "weak.example" {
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

// A tunnel that is on its way keeps connections in only until it fails.
func TestSharedAddressWhileConnecting(t *testing.T) {
	const web, plain = sharedAddr + ":443", sharedAddr + ":80"
	weak := config.Policy{ID: 2, Name: "Weak", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"weak.example"}}
	for _, looked := range [][]string{{"site.example", "weak.example"}, {"site.example", "weak.example", "other.example"}} {
		r := sharedRig(t, weak)
		for _, n := range looked {
			r.lookup(t, n)
		}
		r.e.SetTunnels(map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo"}})
		r.e.SetWaiting(map[string]time.Time{"nyc": {}})
		if got, err := r.hello(t, web, "site.example"); got != "tokyo:"+web {
			t.Errorf("%v: %q %v", looked, got, err)
		}
		if got, err := r.get(t, plain); got != "tokyo:"+plain {
			t.Errorf("%v: port 80: %q %v", looked, got, err)
		}
	}
}

// Leak protection refuses a site's IPv6 and QUIC, also with no kill switch.
func TestSharedAddressLeakProtection(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "Except", Enabled: true, Action: config.ActionDirect, Domains: []string{"other.example"}},
		{ID: 2, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, Leak: config.Leak{IPv6: config.LeakIPv6Block, BlockQUIC: config.Ptr(true)}},
	})
	for _, c := range []struct{ network, dst, want string }{
		{"tcp", "[2001:db8::50]:80", "third.example"},
		{"tcp", "[2001:db8::50]:443", "third.example"},
		{"udp", sharedAddr + ":443", "third.example"},
	} {
		dst := netip.MustParseAddrPort(c.dst)
		for _, n := range []string{"third.example", "other.example"} {
			r.e.names.add(dst.Addr(), []string{n}, time.Hour)
		}
		r.e.SetTunnels(nil) // it goes out directly, but for what is refused
		if got, shared := r.e.namesOf(config.App{}, c.network, dst); got[0] != c.want || !shared {
			t.Errorf("%s %s: %v %v", c.network, c.dst, got, shared)
		}
	}
}

// A site that a rule leads elsewhere since it was looked up.
func TestSharedAddressRedirectedSince(t *testing.T) {
	const web, plain = sharedAddr + ":443", sharedAddr + ":80"
	r := sharedRig(t)
	r.w.dns["new.example"] = []string{"192.0.2.80"}
	r.lookup(t, "site.example")
	r.lookup(t, "other.example")
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"redirect:site.example;to:new.example"}, KillSwitch: config.Ptr(true)}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo"}})
	if got, err := r.hello(t, web, "site.example"); got != "tokyo:192.0.2.80:443" {
		t.Errorf("the site: %q %v", got, err)
	}
	if got, err := r.get(t, plain); got != "direct:"+plain {
		t.Errorf("no name: %q %v", got, err)
	}
}

// The name of an encrypted DNS server, which a policy refuses, does not take
// the other sites at its address with it.
func TestSharedAddressDoHName(t *testing.T) {
	const web = sharedAddr + ":443"
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "Site", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"site.example"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, Leak: config.Leak{BlockDoH: config.Ptr(true)}},
	})
	look := func(names ...string) {
		for _, n := range names {
			r.e.names.add(netip.MustParseAddr(sharedAddr), []string{n}, time.Hour)
		}
	}
	look("cloudflare-dns.com", "other.example")
	if got, err := r.hello(t, web, "carrier.example"); got != "tokyo:"+web {
		t.Errorf("a name nobody looked up: %q %v", got, err)
	}
	look("site.example", "cloudflare-dns.com")
	if got, err := r.hello(t, web, "site.example"); got != "nyc:"+web {
		t.Errorf("the site: %q %v", got, err)
	}
	if got, _ := r.hello(t, web, "cloudflare-dns.com"); got != "" {
		t.Errorf("the DNS server: %q", got)
	}
	// The same beside a site whose tunnel has no kill switch, in any order.
	for _, looked := range [][]string{{"cloudflare-dns.com", "weak.example"}, {"weak.example", "cloudflare-dns.com"}} {
		r = newRig(t, []config.Policy{
			{ID: 1, Name: "Weak", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"weak.example"}},
			{ID: 2, Name: "All", Enabled: true, Tunnels: []string{"tokyo"}, AllTraffic: true, KillSwitch: config.Ptr(true), Leak: config.Leak{BlockDoH: config.Ptr(true)}},
		})
		look(looked...)
		if got, err := r.hello(t, web, "weak.example"); got != "nyc:"+web {
			t.Errorf("%v: the site: %q %v", looked, got, err)
		}
		r.w.mu.Lock()
		r.w.down["nyc"] = true
		r.w.mu.Unlock()
		if got, _ := r.hello(t, web, "cloudflare-dns.com"); got != "" {
			t.Errorf("%v: the DNS server: %q", looked, got)
		}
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
	addr := netip.MustParseAddrPort(sharedAddr + ":80")
	for i := range othersMax + 1 {
		e.names.add(addr.Addr(), []string{"n" + strings.Repeat("y", i) + ".example"}, time.Hour)
	}
	for b.Loop() {
		e.namesOf(config.App{}, "tcp", addr)
	}
}
