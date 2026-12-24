package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/net/dns/dnsmessage"
)

// askedFor looks name up n times and returns the ways the lookups went.
func askedFor(t *testing.T, r *rig, name string, n int) []string {
	t.Helper()
	r.w.mu.Lock()
	r.w.asked = nil
	r.w.mu.Unlock()
	for range n {
		tcpLookup(t, r, "8.8.8.8:53", name)
	}
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	return slices.Clone(r.w.asked)
}

func cdnPolicy(set func(*config.Policy)) []config.Policy {
	p := config.Policy{ID: 1, Name: "video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}}
	if set != nil {
		set(&p)
	}
	return []config.Policy{p}
}

// video.example is an alias of edge.cdn.example. Only the first lookup,
// when nobody can know that, may leave outside the tunnel.
func TestAliasLookups(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	want := []string{"direct video.example", "tokyo video.example", "tokyo video.example"}
	if got := askedFor(t, r, "video.example", 3); !slices.Equal(got, want) {
		t.Errorf("asked %v, want %v", got, want)
	}
}

// With the kill switch, a known alias is not asked directly when the
// tunnel fails.
func TestAliasLookupKillSwitch(t *testing.T) {
	r := newRig(t, cdnPolicy(func(p *config.Policy) { p.KillSwitch = config.Ptr(true) }))
	askedFor(t, r, "video.example", 1)
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.asked = nil
	r.w.mu.Unlock()
	if resp := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "video.example", dnsmessage.TypeA)); resp != nil {
		t.Error("answered although the tunnel is down")
	}
	if len(r.w.asked) != 0 {
		t.Errorf("asked %v", r.w.asked)
	}
}

// Asked through the tunnel, the name leads elsewhere (or nowhere else):
// lookups and connections keep to the tunnel all the same.
func TestAliasDiffersByPlace(t *testing.T) {
	for name, there := range map[string][]string{"other alias": {"asia.other.example"}, "no alias": {"198.51.100.41"}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, cdnPolicy(nil))
			r.w.mu.Lock()
			r.w.dns["asia.other.example"] = []string{"198.51.100.41"}
			r.w.dnsVia = map[string][]string{"tokyo video.example": there}
			r.w.mu.Unlock()
			want := []string{"direct video.example", "tokyo video.example", "tokyo video.example", "tokyo video.example"}
			if got := askedFor(t, r, "video.example", 4); !slices.Equal(got, want) {
				t.Errorf("asked %v, want %v", got, want)
			}
			if got, err := r.get(t, "198.51.100.41:443"); err != nil || got != "tokyo:198.51.100.41:443" {
				t.Errorf("connection: %q %v", got, err)
			}
		})
	}
}

// A name only the network's own resolver knows still resolves, unless the
// policy's kill switch keeps its lookups in the tunnel.
func TestAliasUnknownToTunnel(t *testing.T) {
	const direct, tokyo = "direct video.example", "tokyo video.example"
	for name, tc := range map[string]struct {
		there []string
		kill  bool
		want  []string
		found bool
	}{
		"no such name":  {[]string{"NXDOMAIN"}, false, []string{direct, tokyo, direct, direct}, true},
		"empty answer":  {nil, false, []string{direct, tokyo, direct, direct}, true},
		"cannot answer": {[]string{"SERVFAIL"}, false, []string{direct, tokyo, direct, direct}, true},
		"kill switch":   {[]string{"NXDOMAIN"}, true, []string{direct, tokyo, tokyo}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, cdnPolicy(func(p *config.Policy) { p.KillSwitch = config.Ptr(tc.kill) }))
			r.w.mu.Lock()
			r.w.dnsVia = map[string][]string{tokyo: tc.there}
			r.w.mu.Unlock()
			if got := askedFor(t, r, "video.example", 3); !slices.Equal(got, tc.want) {
				t.Errorf("asked %v, want %v", got, tc.want)
			}
			if _, addrs := tcpLookup(t, r, "8.8.8.8:53", "video.example"); (len(addrs) > 0) != tc.found {
				t.Errorf("addresses %v", addrs)
			}
		})
	}
}

// Without the tunnel for other lookups, the alias' tunnel asks.
func TestAliasOtherDNSDown(t *testing.T) {
	r := newRigWith(t, cdnPolicy(nil), func(c *config.Config) { c.OtherDNS = "nyc" })
	r.e.mu.Lock()
	delete(r.e.tunnels, "nyc")
	r.e.mu.Unlock()
	want := []string{"direct video.example", "tokyo video.example"}
	if got := askedFor(t, r, "video.example", 2); !slices.Equal(got, want) {
		t.Errorf("asked %v, want %v", got, want)
	}
}

func TestLongChainIsCut(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for i := range 100 {
		b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("a.example."), Class: dnsmessage.ClassINET},
			dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(fmt.Sprintf("n%d.example.", i))})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := parseAnswer(msg); len(a.chain) != chainMax {
		t.Errorf("kept %d names", len(a.chain))
	}
}

// The kill switch policy of one app is not weakened by what another app's
// lookups found, nor its alias changed by where those were asked.
func TestAliasAppsApart(t *testing.T) {
	a, b := config.App{Path: "/bin/a"}, config.App{Path: "/bin/b"}
	server := netip.MustParseAddrPort("8.8.8.8:53")
	for name, tc := range map[string]struct {
		pol    config.Policy // app a's
		dnsVia map[string][]string
	}{
		"unknown there": {config.Policy{Tunnels: []string{"nyc"}, Domains: []string{"**.cdn.example"}},
			map[string][]string{"nyc video.example": {"NXDOMAIN"}}},
		"other alias there": {config.Policy{Tunnels: []string{"nyc"}},
			map[string][]string{"nyc video.example": {"plain.example"}}},
		"no alias there": {config.Policy{Tunnels: []string{"nyc"}},
			map[string][]string{"nyc video.example": {"198.51.100.41"}}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.pol.ID, tc.pol.Name, tc.pol.Enabled, tc.pol.Apps = 1, "a", true, []string{a.Path}
			r := newRig(t, []config.Policy{tc.pol, {ID: 2, Name: "b", Enabled: true, Tunnels: []string{"tokyo"},
				Apps: []string{b.Path}, Domains: []string{"**.cdn.example"}, KillSwitch: config.Ptr(true)}})
			r.w.dnsVia = tc.dnsVia
			ask := func(app config.App) { r.e.resolve(app, server, "udp", query(t, "video.example", dnsmessage.TypeA)) }
			ask(b)
			for range 3 {
				ask(a)
				ask(a)
				r.w.mu.Lock()
				r.w.asked = nil
				r.w.mu.Unlock()
				ask(b)
				if !slices.Equal(r.w.asked, []string{"tokyo video.example"}) {
					t.Fatalf("b asked %v", r.w.asked)
				}
			}
		})
	}
}

// The tunnel's answer leads to a name the same policy refuses.
func TestAliasToDroppedName(t *testing.T) {
	r := newRig(t, cdnPolicy(func(p *config.Policy) { p.Domains = append(p.Domains, "drop:plain.example") }))
	r.w.dnsVia = map[string][]string{"tokyo video.example": {"plain.example"}}
	want := []string{"direct video.example", "tokyo video.example", "tokyo video.example", "tokyo video.example"}
	if got := askedFor(t, r, "video.example", 4); !slices.Equal(got, want) {
		t.Errorf("asked %v, want %v", got, want)
	}
}

// A device that uses this computer's alias remembers itself which tunnel
// does not know the name.
func TestAliasUnknownForDevice(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	r.w.dnsVia = map[string][]string{"tokyo video.example": {"NXDOMAIN"}}
	server := netip.MustParseAddrPort("8.8.8.8:53")
	q := query(t, "video.example", dnsmessage.TypeA)
	r.e.resolve(config.App{}, server, "udp", q)
	for range 3 {
		r.e.resolve(config.App{Device: "phone"}, server, "udp", q)
	}
	want := []string{"direct video.example", "tokyo video.example", "direct video.example", "direct video.example", "direct video.example"}
	if !slices.Equal(r.w.asked, want) {
		t.Errorf("asked %v, want %v", r.w.asked, want)
	}
	if rt, _ := r.e.planLookup(context.Background(), config.App{}, server, "video.example"); len(rt.tuns) != 1 {
		t.Error("the device's finding changed this computer's lookups")
	}
}

// A tunnel without a resolver of its own cannot ask the local network's:
// such a lookup goes as before. One that does not answer is left alone
// for a while.
func TestAliasTunnelWithoutResolver(t *testing.T) {
	r := newRig(t, cdnPolicy(func(p *config.Policy) { p.Tunnels, p.KillSwitch = []string{"nyc"}, config.Ptr(true) }))
	r.e.names.learnAlias(answer{chain: []string{"video.example", "edge.cdn.example"}})
	for server, want := range map[string]string{"192.168.1.1:53": "direct", "8.8.8.8:53": "nyc"} {
		rt, _ := r.e.planLookup(context.Background(), config.App{}, netip.MustParseAddrPort(server), "video.example")
		got := rt.via
		if len(rt.tuns) > 0 {
			got = rt.tuns[0].id
		}
		if got != want {
			t.Errorf("resolver %s: via %q, want %q", server, got, want)
		}
	}

	r = newRig(t, cdnPolicy(nil))
	askedFor(t, r, "video.example", 1)
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	askedFor(t, r, "video.example", 1)
	r.w.mu.Lock()
	r.w.down["tokyo"] = false
	r.w.mu.Unlock()
	if got := askedFor(t, r, "video.example", 1); !slices.Equal(got, []string{"direct video.example"}) {
		t.Errorf("asked %v", got)
	}
	now := time.Now().Add(-silentLife - time.Minute)
	r.e.names.mu.Lock()
	for id := range r.e.names.aliases["video.example"].avoid {
		r.e.names.aliases["video.example"].avoid[id] = now
	}
	r.e.names.mu.Unlock()
	if got := askedFor(t, r, "video.example", 1); !slices.Equal(got, []string{"tokyo video.example"}) {
		t.Errorf("later: asked %v", got)
	}
}

// A tunnel that is on its way is not left out afterwards, and one known
// not to know the name is not waited for.
func TestAliasWhileTunnelStarts(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	r.e.HoldTimeout = 200 * time.Millisecond
	server := netip.MustParseAddrPort("8.8.8.8:53")
	q := query(t, "video.example", dnsmessage.TypeA)
	ask := func() []string {
		r.w.mu.Lock()
		r.w.asked = nil
		r.w.mu.Unlock()
		r.e.resolve(config.App{}, server, "udp", q)
		return r.w.asked
	}
	set := func(down bool) {
		r.w.mu.Lock()
		r.w.down["tokyo"] = down
		r.w.mu.Unlock()
		w := map[string]time.Time{}
		if down {
			w["tokyo"] = time.Time{}
		}
		r.e.SetWaiting(w)
	}
	ask()
	set(true)
	for range 2 {
		if got := ask(); len(got) != 0 {
			t.Errorf("while the tunnel reconnects: asked %v", got)
		}
	}
	set(false)
	if got := ask(); !slices.Equal(got, []string{"tokyo video.example"}) {
		t.Errorf("back: asked %v", got)
	}

	r.e.names.avoidTunnel([]string{"video.example", "edge.cdn.example"}, "tokyo", unknownLife)
	r.e.mu.Lock()
	delete(r.e.tunnels, "tokyo")
	r.e.mu.Unlock()
	set(true)
	if got := ask(); !slices.Equal(got, []string{"direct video.example"}) {
		t.Errorf("name unknown to the starting tunnel: asked %v", got)
	}
}

// The tunnel's resolver may have the same address as the local one.
func TestAliasSameResolverAddress(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	askedFor(t, r, "video.example", 1)
	if rt, _ := r.e.planLookup(context.Background(), config.App{}, netip.MustParseAddrPort("10.64.0.1:53"), "video.example"); len(rt.tuns) != 1 {
		t.Errorf("route %+v", rt)
	}
}

// What another app's lookup found elsewhere is not this app's alias.
func TestAliasNotFromPolicyLookup(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "a", Enabled: true, Tunnels: []string{"nyc"}, Apps: []string{"/bin/a"}},
		{ID: 2, Name: "b", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}},
	})
	r.w.dns["video.example"] = []string{"198.51.100.30"}
	r.w.dnsVia = map[string][]string{"nyc video.example": {"edge.cdn.example"}}
	r.e.resolve(config.App{Path: "/bin/a"}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "video.example", dnsmessage.TypeA))
	want := []string{"direct video.example", "direct video.example"}
	if got := askedFor(t, r, "video.example", 2); !slices.Equal(got, want) {
		t.Errorf("asked %v", got)
	}
}

// A resolver that cannot answer a newer type still answers addresses.
func TestAliasOtherTypeFails(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	askedFor(t, r, "video.example", 1)
	r.w.dnsVia = map[string][]string{"tokyo video.example": {"SERVFAIL"}}
	r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "video.example", dnsmessage.TypeHTTPS))
	r.w.dnsVia = nil
	if slices.Contains(r.w.asked[1:], "direct video.example") {
		t.Errorf("asked %v", r.w.asked)
	}
	if got := askedFor(t, r, "video.example", 1); !slices.Equal(got, []string{"tokyo video.example"}) {
		t.Errorf("address: asked %v", got)
	}
}

// The one usable tunnel does not know the name, the other still starts:
// the lookup waits for that one.
func TestAliasWaitsForOtherTunnel(t *testing.T) {
	r := newRig(t, cdnPolicy(func(p *config.Policy) { p.Tunnels = []string{"tokyo", "nyc"} }))
	server := netip.MustParseAddrPort("8.8.8.8:53")
	chain := []string{"video.example", "edge.cdn.example"}
	r.e.names.learnAlias(answer{chain: chain})
	r.e.names.avoidTunnel(chain, "nyc", unknownLife)
	r.e.mu.Lock()
	all := r.e.tunnels
	dec := r.e.dec
	r.e.tunnels = map[string]Tunnel{"nyc": all["nyc"]}
	r.e.mu.Unlock()
	r.e.SetWaiting(map[string]time.Time{"tokyo": {}})
	time.AfterFunc(100*time.Millisecond, func() {
		r.e.Set(dec, all)
		r.e.SetWaiting(nil)
	})
	if resp := r.e.resolve(config.App{}, server, "udp", query(t, "video.example", dnsmessage.TypeA)); resp == nil {
		t.Error("no answer")
	}
	if !slices.Equal(r.w.asked, []string{"tokyo video.example"}) {
		t.Errorf("asked %v", r.w.asked)
	}
}

// neverUpTunnel never had a session: it has no address yet.
type neverUpTunnel struct{ *fakeTunnel }

func (neverUpTunnel) Has(netip.Addr) bool { return false }
func (neverUpTunnel) DNS() []netip.Addr   { return nil }

func (neverUpTunnel) NeverUp() bool { return true }

// A connected tunnel without a resolver of its own that does not carry
// the program's (here: IPv6): the lookup goes as before.
func TestAliasResolverNotCarried(t *testing.T) {
	r := newRig(t, cdnPolicy(func(p *config.Policy) { p.Tunnels, p.KillSwitch = []string{"nyc"}, config.Ptr(true) }))
	r.e.names.learnAlias(answer{chain: []string{"video.example", "edge.cdn.example"}})
	for _, server := range []string{"[fe80::1]:53", "[2001:db8::53]:53"} {
		if rt, _ := r.e.planLookup(context.Background(), config.App{}, netip.MustParseAddrPort(server), "video.example"); rt.via != "direct" {
			t.Errorf("resolver %s: route %+v", server, rt)
		}
	}
}

func TestAliasTunnelNeverConnected(t *testing.T) {
	for _, server := range []string{"8.8.8.8:53", "192.168.1.1:53"} {
		for _, kill := range []bool{true, false} {
			r := newRig(t, cdnPolicy(func(p *config.Policy) { p.KillSwitch = config.Ptr(kill) }))
			r.e.names.learnAlias(answer{chain: []string{"video.example", "edge.cdn.example"}})
			r.e.mu.Lock()
			r.e.tunnels = map[string]Tunnel{"tokyo": neverUpTunnel{&fakeTunnel{w: r.w, id: "tokyo"}}}
			r.e.mu.Unlock()
			if !kill {
				r.e.SetWaiting(map[string]time.Time{"tokyo": {}})
			}
			r.e.resolve(config.App{}, netip.MustParseAddrPort(server), "udp", query(t, "video.example", dnsmessage.TypeA))
			if len(r.w.asked) != 0 {
				t.Errorf("resolver %s, kill switch %v: asked %v", server, kill, r.w.asked)
			}
		}
	}
}

// if: and route: rules count for the alias as for a name: its lookups go
// where its connections may go, and what blocks only blocks those.
func TestAliasConditionalRules(t *testing.T) {
	want := []string{"direct video.example", "tokyo video.example", "tokyo video.example"}
	for rule, blocked := range map[string]bool{
		"if:plain.example;then:route:edge.cdn.example": false,
		"route:**.cdn.example":                         false,
		"drop[ttl=-1]:edge.cdn.example":                true,
	} {
		t.Run(rule, func(t *testing.T) {
			// Asked through the tunnel, the name leads elsewhere.
			for _, there := range [][]string{nil, {"198.51.100.41"}} {
				r := newRig(t, cdnPolicy(func(p *config.Policy) {
					p.KillSwitch = config.Ptr(true)
					p.Domains = []string{rule}
					if blocked {
						p.Domains = append(p.Domains, "**.cdn.example")
					}
				}))
				dst := "203.0.113.10:443"
				if there != nil {
					r.w.dnsVia = map[string][]string{"tokyo video.example": there}
					dst = "198.51.100.41:443"
				}
				if got := askedFor(t, r, "video.example", 3); !slices.Equal(got, want) {
					t.Errorf("answer %v: asked %v, want %v", there, got, want)
				}
				if got, err := r.get(t, dst); blocked && err == nil {
					t.Errorf("answer %v: not blocked: %q", there, got)
				}
			}
		})
	}
}

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// An alias never moves a lookup out of a tunnel it went through before.
func TestAliasKeepsTunnels(t *testing.T) {
	other := func(c *config.Config) { c.OtherDNS = "nyc" }
	for name, tc := range map[string]struct {
		pols []config.Policy
		set  func(*config.Config)
		want string
	}{
		"other lookups' tunnel": {cdnPolicy(nil), other, "nyc"},
		"other lookups' tunnel, kill switch": {
			cdnPolicy(func(p *config.Policy) { p.KillSwitch = config.Ptr(true) }), other, "tokyo"},
		"direct policy": {cdnPolicy(func(p *config.Policy) { p.Action, p.Tunnels = config.ActionDirect, nil }), other, "nyc"},
		"blocked alias": {cdnPolicy(func(p *config.Policy) { p.Domains = []string{"drop:**.cdn.example"} }), other, "nyc"},
		"blocked alias of a policy's name": {append(
			cdnPolicy(func(p *config.Policy) { p.Domains = []string{"drop:**.cdn.example"} }),
			config.Policy{ID: 2, Name: "sites", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"video.example"}}), nil, "nyc"},
		"excluded name": {cdnPolicy(func(p *config.Policy) { p.Domains = append(p.Domains, "!video.example") }), nil, "direct"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, tc.pols, tc.set)
			if got := askedFor(t, r, "video.example", 2); len(got) != 2 || got[1] != tc.want+" video.example" {
				t.Errorf("asked %v, want the second through %s", got, tc.want)
			}
		})
	}
}

// An answer without addresses (here: to an AAAA query) teaches the alias
// too, and a device's lookups teach only that device.
func TestAliasLearning(t *testing.T) {
	r := newRig(t, cdnPolicy(nil))
	server := netip.MustParseAddrPort("8.8.8.8:53")
	r.e.resolve(config.App{Device: "phone"}, server, "udp", query(t, "video.example", dnsmessage.TypeAAAA))
	via := func(app config.App) string {
		rt, _ := r.e.planLookup(context.Background(), app, server, "video.example")
		if len(rt.tuns) > 0 {
			return rt.tuns[0].id
		}
		return rt.via
	}
	if got := via(config.App{Device: "phone"}); got != "tokyo" {
		t.Errorf("the device: via %q, want tokyo", got)
	}
	if got := via(config.App{Device: "tablet"}); got != "direct" {
		t.Errorf("another device: via %q, want direct", got)
	}
	if got := via(config.App{}); got != "direct" {
		t.Errorf("this computer: via %q, want direct", got)
	}
	r.e.SetPause(Pause{On: true})
	if got := via(config.App{Device: "phone"}); got != "direct" {
		t.Errorf("paused: via %q, want direct", got)
	}
}

func TestAliasStore(t *testing.T) {
	n := newNames(3)
	now := time.Now()
	n.now = func() time.Time { return now }
	addr := []netip.Addr{netip.MustParseAddr("203.0.113.1")}
	for i := range 10 {
		n.learnAlias(answer{chain: []string{fmt.Sprintf("n%d.example", i), "edge.example"}})
	}
	if len(n.aliases) != 3 || n.alias("n9.example").chain == nil {
		t.Errorf("kept %v", n.aliases)
	}
	// No addresses and no CNAME (an error, or no such record): says nothing.
	n.learnAlias(answer{chain: []string{"n9.example"}})
	if n.alias("n9.example").chain == nil {
		t.Error("forgotten after an empty answer")
	}
	n.learnAlias(answer{chain: []string{"n9.example"}, addrs: addr})
	if n.alias("n9.example").chain != nil {
		t.Error("kept although the name has no alias now")
	}
	n.learnAlias(answer{chain: []string{"m.example", "edge.example"}})
	now = now.Add(aliasLife + time.Second)
	if n.alias("m.example").chain != nil {
		t.Error("kept past its life")
	}
}
