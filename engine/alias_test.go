package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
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
		"cannot answer": {[]string{"SERVFAIL"}, false, []string{direct, tokyo, direct, tokyo, direct}, true},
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
		rt, _ := r.e.planLookup(app, "video.example")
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
	if len(n.aliases) != 3 || n.alias("n9.example") == nil {
		t.Errorf("kept %v", n.aliases)
	}
	// No addresses and no CNAME (an error, or no such record): says nothing.
	n.learnAlias(answer{chain: []string{"n9.example"}})
	if n.alias("n9.example") == nil {
		t.Error("forgotten after an empty answer")
	}
	n.learnAlias(answer{chain: []string{"n9.example"}, addrs: addr})
	if n.alias("n9.example") != nil {
		t.Error("kept although the name has no alias now")
	}
	n.learnAlias(answer{chain: []string{"m.example", "edge.example"}})
	now = now.Add(aliasLife + time.Second)
	if n.alias("m.example") != nil {
		t.Error("kept past its life")
	}
	n.aliasUnusable("u.example")
	n.learnAlias(answer{chain: []string{"u.example", "edge.example"}})
	if n.alias("u.example") != nil {
		t.Error("used although the tunnel does not know the name")
	}
}
