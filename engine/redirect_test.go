package engine

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func redirectRig(t *testing.T, set func(*config.Policy), rules ...string) *rig {
	p := config.Policy{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: rules}
	if set != nil {
		set(&p)
	}
	r := newRig(t, []config.Policy{p})
	r.w.dns["new.example"] = []string{"alias.example"}
	r.w.dns["alias.example"] = []string{"192.0.2.80"}
	r.w.dns["old.example"] = []string{"198.51.100.1"}
	return r
}

func asked(r *rig) []string {
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	return slices.Clone(r.w.asked)
}

var kill = func(p *config.Policy) { p.KillSwitch = config.Ptr(true) }

func TestRedirectName(t *testing.T) {
	r := redirectRig(t, nil, "redirect:gone.example;to:new.example")
	since := newest(r.e)
	// The old name does not exist, and nobody is asked for it.
	if a := r.lookup(t, "www.gone.example"); !slices.Equal(a, []string{"192.0.2.80"}) {
		t.Fatalf("addresses: %v", a)
	}
	for _, a := range asked(r) {
		if a != "tokyo new.example" {
			t.Errorf("asked %q", a)
		}
	}
	rec := last(t, r.e, since, "www.gone.example")
	if rec.Verdict.Redirect != "new.example" || rec.Via != "tokyo" || !slices.Equal(rec.Answers, []string{"192.0.2.80"}) {
		t.Errorf("record %+v", rec)
	}
	since = newest(r.e)
	if got, err := r.get(t, "192.0.2.80:443"); err != nil || got != "tokyo:192.0.2.80:443" {
		t.Errorf("connection: %q %v", got, err)
	}
	if rec := last(t, r.e, since, "192.0.2.80:443"); rec.Name != "www.gone.example" || rec.Verdict.Redirect != "new.example" || rec.Via != "tokyo" {
		t.Errorf("record %+v", rec)
	}
}

// A program that knew the old address already, or looked it up elsewhere.
func TestRedirectOldAddress(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example", "redirect:203.0.113.0/24;to:192.0.2.90")
	r.e.names.add(netip.MustParseAddr("198.51.100.1"), []string{"old.example"}, time.Hour)
	for dst, want := range map[string]string{
		"198.51.100.1:80": "tokyo:192.0.2.80:80",
		"203.0.113.7:81":  "tokyo:192.0.2.90:81",
		"203.0.114.7:81":  "direct:203.0.114.7:81",
	} {
		if got, err := r.get(t, dst); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", dst, got, err, want)
		}
	}
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("203.0.113.7:99"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("hi"))
	b := make([]byte, 20)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "tokyo:hi" {
		t.Errorf("udp: %q %v", b[:n], err)
	}
}

// Nothing gets past the policy's tunnel: neither the lookup of the new name
// nor the connection.
func TestRedirectKillSwitch(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example", "redirect:203.0.113.7;to:new.example")
	r.w.onDial = func() { t.Error("went out directly") }
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeHTTPS} {
		r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "old.example", typ))
	}
	since := newest(r.e)
	if got, err := r.get(t, "203.0.113.7:443"); err == nil {
		t.Errorf("connected: %q", got)
	}
	if rec := last(t, r.e, since, "203.0.113.7:443"); rec.Via != "block" || !strings.Contains(rec.Error, "new.example could not be looked up") {
		t.Errorf("record %+v", rec)
	}
	if a := asked(r); len(a) != 0 {
		t.Errorf("asked %v", a)
	}
}

func TestRedirectAnswers(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example", "redirect:addr.example;to:192.0.2.5", "redirect:six.example;to:2001:db8::5",
		"redirect:none.example;to:missing.example", "drop:drop.example", "redirect:drop.example;to:new.example", "!=not.old.example")
	ask := func(name string, typ dnsmessage.Type) (dnsmessage.Message, bool) {
		var m dnsmessage.Message
		resp := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, name, typ))
		return m, resp != nil && m.Unpack(resp) == nil
	}
	const a, aaaa = dnsmessage.TypeA, dnsmessage.TypeAAAA
	for _, tc := range []struct {
		name string
		typ  dnsmessage.Type
		want int
	}{{"old.example", a, 1}, {"old.example", aaaa, 0}, {"old.example", dnsmessage.TypeHTTPS, 0}, {"addr.example", a, 1}, {"addr.example", aaaa, 0},
		{"six.example", a, 0}, {"six.example", aaaa, 1}, {"none.example", a, 0}} {
		m, ok := ask(tc.name, tc.typ)
		if !ok || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != tc.want || cleanName(m.Questions[0].Name.String()) != tc.name {
			t.Errorf("%s %v: %+v", tc.name, tc.typ, m)
		}
		for _, x := range m.Answers {
			if cleanName(x.Header.Name.String()) != tc.name || x.Header.TTL == 0 || x.Header.TTL > 60 {
				t.Errorf("%s: %+v", tc.name, x)
			}
		}
	}
	for _, s := range asked(r) {
		if strings.HasSuffix(s, " old.example") || strings.HasPrefix(s, "direct") {
			t.Errorf("asked %q", s)
		}
	}
	// Exclusions and drop: rules come first.
	ask("not.old.example", a)
	ask("drop.example", a)
	if s := asked(r); !slices.Contains(s, "direct not.old.example") || !slices.ContainsFunc(s, func(s string) bool { return strings.HasSuffix(s, " drop.example") }) {
		t.Errorf("asked %v", s)
	}
	r.e.names.add(netip.MustParseAddr("192.0.2.200"), []string{"drop.example"}, time.Hour)
	if got, err := r.get(t, "192.0.2.200:80"); err == nil {
		t.Errorf("dropped: %q", got)
	}
	// A new name goes by the rules of its own.
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
}

// What refuses addresses goes by the address the rule leads to.
func TestRedirectIntoRefused(t *testing.T) {
	r := redirectRig(t, func(p *config.Policy) { p.Leak.IPv6 = config.LeakIPv6Block },
		"redirect:203.0.113.1;to:192.0.2.9", "drop:cidr:192.0.2.0/28", "redirect:203.0.113.2;to:2001:db8::1", "redirect:203.0.113.3;to:loop.example", "redirect:203.0.113.4;to:192.168.7.9")
	r.w.dns["loop.example"] = []string{"127.0.0.1"}
	for _, dst := range []string{"203.0.113.1:80", "203.0.113.2:80", "203.0.113.3:80"} {
		since := newest(r.e)
		if got, err := r.get(t, dst); err == nil {
			t.Errorf("%s: %q", dst, got)
		}
		if rec := last(t, r.e, since, dst); rec.Via != "block" || (rec.Error == "") != (dst != "203.0.113.3:80") {
			t.Errorf("%s: %+v", dst, rec) // an error only where nothing refuses it
		}
	}
	// A device on this network is reached as it is, elsewhere by the tunnel.
	if got, err := r.get(t, "203.0.113.4:80"); err != nil || got != "tokyo:192.168.7.9:80" {
		t.Errorf("%q %v", got, err)
	}
	r.e.plat = linkWorld{appWorld{r.w, nil}, netip.MustParsePrefix("192.168.7.0/24")}
	if got, err := r.get(t, "203.0.113.4:80"); err != nil || got != "direct:192.168.7.9:80" {
		t.Errorf("%q %v", got, err)
	}
}

func TestRedirectPauseAndChange(t *testing.T) {
	r := redirectRig(t, nil, "redirect:203.0.113.7;to:new.example")
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Fatalf("%q %v", got, err)
	}
	n := len(asked(r))
	r.get(t, "203.0.113.7:80")
	if len(asked(r)) != n {
		t.Error("looked up again at once")
	}
	r.e.SetPause(Pause{On: true})
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "direct:203.0.113.7:80" {
		t.Errorf("paused: %q %v", got, err)
	}
	r.e.SetPause(Pause{})
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: []string{"redirect:203.0.113.7;to:192.0.2.1"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "direct:192.0.2.1:80" {
		t.Errorf("changed: %q %v", got, err)
	}
}

// A drop: rule that leaves connections unanswered does so where the redirect
// leads, too.
func TestRedirectIntoPretend(t *testing.T) {
	r := redirectRig(t, nil, "redirect:203.0.113.1;to:192.0.2.9", "drop[type=pretend]:cidr:192.0.2.0/28")
	since := newest(r.e)
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort("203.0.113.1:80"))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	c.Close()
	if rec := last(t, r.e, since, "203.0.113.1:80"); rec.Via != "block" || rec.Error != "" {
		t.Errorf("record %+v", rec)
	}
}

// A device is not led to what the server does not let it connect to.
func TestRedirectDeviceToOwn(t *testing.T) {
	r := redirectRig(t, func(p *config.Policy) { p.Action, p.Tunnels = config.ActionDirect, nil }, "redirect:old.example;to:new.example", "redirect:203.0.113.7;to:new.example")
	r.e.SetResolvers(nil, func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("8.8.8.8")} })
	phone, own := netip.MustParseAddr("10.98.0.2"), netip.MustParseAddr("192.0.2.80")
	r.e.SetDevices(func(a netip.Addr) (string, bool) { return "phone", a == phone })
	connect := func() (refused bool) {
		r.e.TCP(netip.AddrPortFrom(phone, 40000), netip.MustParseAddrPort("203.0.113.7:80"), func() (net.Conn, error) {
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() { refused = true })
		return refused
	}
	if connect() {
		t.Fatal("refused, though the address is another computer's")
	}
	// It becomes this computer's own while the connection is opened.
	r.w.onDial = func() { r.e.SetOwn(func(a netip.Addr) bool { return a == own }) }
	if !connect() {
		t.Error("connected to this computer")
	}
	r.w.onDial = nil
	r.e.led = ledCache{}
	if !connect() {
		t.Error("connected to this computer")
	}
	if a, _, _, _ := r.e.ledAddrs(t.Context(), decide.Flow{App: config.App{Path: "/usr/bin/curl"}, Names: []string{"old.example"}, Lookup: true},
		decide.Verdict{Policy: 1, Redirect: "new.example"}, netip.MustParseAddrPort("8.8.8.8:53"), dnsmessage.TypeA); len(a) != 1 {
		t.Errorf("a program of this computer: %v", a)
	}
}

// The new name is looked up as well: its address still belongs to the old
// one, whose policy has a kill switch.
func TestRedirectSharedAddress(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example")
	r.lookup(t, "old.example")
	r.lookup(t, "new.example")
	since := newest(r.e)
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
	if rec := last(t, r.e, since, "192.0.2.80:80"); rec.Name != "old.example" {
		t.Errorf("record %+v", rec)
	}
	// Not once the rule is gone.
	r.e.Set(decide.New(config.Default(), nil), nil)
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "direct:192.0.2.80:80" {
		t.Errorf("without the rule: %q %v", got, err)
	}
}

func TestRedirectLongAnswer(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example")
	r.w.cut = true
	if resp := r.e.resolve(config.App{}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "old.example", dnsmessage.TypeA)); resp == nil {
		t.Fatal("no answer")
	} else if a, _ := parseAnswer(resp); len(a.addrs) != 1 {
		t.Errorf("answer %+v", a)
	}
}

// What one app may not look up says nothing about the others.
func TestRedirectPerApp(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example", "app:(name:curl):drop[blockDNS=true]:new.example")
	for _, order := range [][]string{{"curl", "wget"}, {"wget", "curl"}} {
		r.e.led = ledCache{}
		for _, app := range order {
			resp := r.e.resolve(config.App{Path: "/usr/bin/" + app}, netip.MustParseAddrPort("8.8.8.8:53"), "udp", query(t, "old.example", dnsmessage.TypeA))
			if a, _ := parseAnswer(resp); (len(a.addrs) == 1) != (app == "wget") {
				t.Errorf("%v: %s: %+v", order, app, a)
			}
		}
	}
}

// The waits for a tunnel that does not come do not add up.
func TestRedirectOneDeadline(t *testing.T) {
	r := redirectRig(t, kill, "redirect:203.0.113.7;to:new.example")
	r.e.HoldTimeout, r.e.DialTimeout = 400*time.Millisecond, 200*time.Millisecond
	r.e.Set(r.e.dec, nil)
	r.e.SetWaiting(map[string]time.Time{"tokyo": time.Now().Add(time.Minute)})
	began := time.Now()
	if got, err := r.get(t, "203.0.113.7:80"); err == nil {
		t.Errorf("connected: %q", got)
	}
	if d := time.Since(began); d > 1200*time.Millisecond { // 400 for the plan, 400 for one lookup
		t.Errorf("refused after %v", d)
	}
}

// The same where the network extension hands the connection over, with no
// name or the address as one, and where another policy takes the address
// whatever its name.
func TestRedirectSharedAddressElsewhere(t *testing.T) {
	const addr = "192.0.2.80:80"
	r := redirectRig(t, kill, "redirect:old.example;to:new.example")
	r.lookup(t, "old.example")
	r.lookup(t, "new.example")
	for _, name := range []string{"", "192.0.2.80", "old.example"} {
		since := newest(r.e)
		r.e.Flow(config.App{}, name, netip.MustParseAddrPort(addr), func() (net.Conn, error) {
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() {})
		if rec := last(t, r.e, since, addr); rec.Via != "tokyo" {
			t.Errorf("named %q: %+v", name, rec)
		}
	}
	for _, other := range []config.Policy{
		{ID: 2, Name: "rest", Enabled: true, Tunnels: []string{"nyc"}, AllTraffic: true},
		{ID: 2, Name: "range", Enabled: true, Action: config.ActionDirect, CIDRs: []string{"192.0.2.0/24"}},
		{ID: 2, Name: "site", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"new.example"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "direct site", Enabled: true, Action: config.ActionDirect, Domains: []string{"new.example"}},
	} {
		want := "tokyo:" + addr
		if other.Name == "site" { // a rule of its own
			want = "nyc:" + addr
		}
		r := newRig(t, []config.Policy{{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true),
			Domains: []string{"redirect:old.example;to:new.example"}}, other})
		r.w.dns["new.example"] = []string{"192.0.2.80"}
		r.lookup(t, "old.example")
		r.lookup(t, "new.example")
		if got, err := r.get(t, addr); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", other.Name, got, err, want)
		}
	}
}

// Once no rule leads the old name there, it says nothing about the address.
func TestRedirectGoneNotKept(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example")
	r.lookup(t, "old.example")
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionBlock, Domains: []string{"old.example"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
	r.lookup(t, "new.example")
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "direct:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
}

// silentTunnel never opens a connection.
type silentTunnel struct{ fakeTunnel }

func (t *silentTunnel) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// strictWorld opens nothing for a caller that gave up.
type strictWorld struct{ *world }

func (w strictWorld) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return w.world.DialDirect(ctx, network, dst)
}

// Without a kill switch it goes out directly after all tunnels were tried,
// like any other connection.
func TestRedirectFallsBack(t *testing.T) {
	r := redirectRig(t, func(p *config.Policy) { p.Tunnels = []string{"tokyo", "nyc"} }, "redirect:203.0.113.7;to:192.0.2.80")
	r.e.HoldTimeout, r.e.DialTimeout = 100*time.Millisecond, 100*time.Millisecond
	r.e.plat = strictWorld{r.w}
	r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": &silentTunnel{fakeTunnel{w: r.w, id: "tokyo"}}, "nyc": &silentTunnel{fakeTunnel{w: r.w, id: "nyc"}}})
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "direct:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
}

// The rule leads elsewhere now, or the new name moved: an address known from
// before still means what the program was told.
func TestRedirectTargetMoved(t *testing.T) {
	r := redirectRig(t, kill, "redirect:old.example;to:new.example")
	set := func(name, to string) {
		r.w.mu.Lock()
		defer r.w.mu.Unlock()
		r.w.dns[name] = []string{to}
	}
	set("third.example", "192.0.2.80")
	set("other.example", "192.0.2.99")
	r.lookup(t, "old.example")
	r.lookup(t, "third.example")
	set("alias.example", "192.0.2.81")
	r.e.led = ledCache{}
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("new.example moved: %q %v", got, err)
	}
	c := config.Default()
	c.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"redirect:old.example;to:other.example"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo"}})
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "direct:192.0.2.80:80" {
		t.Errorf("rule changed: %q %v", got, err)
	}
	r.lookup(t, "old.example")
	if got, err := r.get(t, "192.0.2.99:80"); err != nil || got != "tokyo:192.0.2.99:80" {
		t.Errorf("rule changed: %q %v", got, err)
	}
}

// A site that sends its visitors on to its other name: connections go to that
// one's addresses then, asked for the same way, also where the program still
// has the addresses from before.
func TestRedirectMoved(t *testing.T) {
	r := redirectRig(t, nil, "redirect:old.example;to:new.example")
	r.w.dns["www.new.example"] = []string{"192.0.2.90"}
	r.lookup(t, "old.example")
	open := func() Record {
		t.Helper()
		since := newest(r.e)
		c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort("192.0.2.80:8443"))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		return last(t, r.e, since, "192.0.2.80:8443")
	}
	open()
	if slices.Contains(asked(r), "tokyo www.new.example") {
		t.Fatal("asked too early")
	}
	var app config.App
	for _, rec := range r.e.Records() {
		app = rec.App
	}
	r.e.led.move(app, decide.Verdict{Policy: 1, Redirect: "new.example"}, "www.new.example")
	if rec := open(); rec.Via != "tokyo" || rec.Verdict.Redirect != "new.example" {
		t.Errorf("%+v", rec)
	}
	if a := asked(r); !slices.Contains(a, "tokyo www.new.example") || slices.Contains(a, "direct www.new.example") {
		t.Errorf("asked %v", a)
	}
	if a := r.lookup(t, "old.example"); !slices.Equal(a, []string{"192.0.2.90"}) {
		t.Errorf("addresses: %v", a)
	}
}
