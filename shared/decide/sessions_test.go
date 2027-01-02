package decide

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// sim is a device with one policy, a clock and an address for each name.
type sim struct {
	t     *testing.T
	e     *Engine
	s     *Sessions
	now   time.Time
	addrs map[string]netip.Addr
}

func newSim(t *testing.T, domains ...string) *sim {
	m := &sim{t: t, s: NewSessions(), now: time.Unix(1e9, 0), addrs: map[string]netip.Addr{}}
	m.s.Now = func() time.Time { return m.now }
	m.rules(domains...)
	return m
}

func (m *sim) rules(domains ...string) {
	m.t.Helper()
	c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}},
		Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: domains}}}
	if err := c.Validate(); err != nil {
		m.t.Fatal(err)
	}
	m.e = New(c, nil)
}

func (m *sim) addr(name string) netip.Addr {
	if !m.addrs[name].IsValid() {
		m.addrs[name] = netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", len(m.addrs)+1))
	}
	return m.addrs[name]
}

func (m *sim) lookup(device, name string) {
	m.e.Looked(m.s, config.App{Device: device}, "", false, []string{name}, []netip.Addr{m.addr(name)}, false, false)
}

func (m *sim) flow(device, name string) Flow {
	return Flow{App: config.App{Device: device}, Names: []string{name}, Dst: m.addr(name), Network: "tcp", Port: 443, Sessions: m.s}
}

// open opens a connection and says what became of it.
func (m *sim) open(device, name string) (string, *Conn) {
	f := m.flow(device, name)
	f.Opening = true
	v := m.e.Decide(f)
	if v.Action == config.ActionBlock {
		return v.Action, nil
	}
	return v.Action, m.s.Opened(device, f.Names, f.Dst)
}

// try opens a connection, closes it and checks where it went.
func (m *sim) try(what, device, name, want string) {
	m.t.Helper()
	got, c := m.open(device, name)
	if c != nil {
		c.Close()
	}
	if got != want {
		m.t.Errorf("%s: %s, want %s", what, got, want)
	}
}

const (
	tun    = config.ActionTunnel
	direct = config.ActionDirect
	block  = config.ActionBlock
)

func TestConditionFollowsOpenConnections(t *testing.T) {
	m := newSim(t, "if:or:(netflix.example,hulu.example);then:drop:or:(one.example,two.example);else:route:or:(one.example,two.example)")
	m.try("nothing open", "", "one.example", tun)
	got, c := m.open("", "www.hulu.example")
	if got != tun {
		t.Fatal(got)
	}
	m.try("Hulu open", "", "one.example", block)
	m.try("Hulu open", "", "two.example", block)
	m.try("another device", "phone", "one.example", tun)
	_, other := m.open("phone", "netflix.example")
	m.try("Netflix open there", "phone", "one.example", block)
	other.Close()
	m.try("still open here", "", "one.example", block)
	c.Close()
	c.Close() // twice does no harm
	m.try("closed", "", "one.example", tun)
	if open, _ := m.s.Size(""); open != 0 {
		t.Error("connections left:", open)
	}
}

func TestNegatedCondition(t *testing.T) {
	m := newSim(t, "if:and:(netflix.example,not:=help.netflix.example);then:route:cdn.example")
	_, a := m.open("", "netflix.example")
	defer a.Close()
	_, b := m.open("", "help.netflix.example")
	m.try("help is open", "", "cdn.example", direct)
	b.Close()
	m.try("help is closed", "", "cdn.example", tun)
}

// Without a part that says otherwise, a session lasts its time after its
// last connection.
func TestSessionTime(t *testing.T) {
	m := newSim(t, "if:a.example;then:route[ttl=5m]:cdn.example")
	_, a := m.open("", "a.example")
	_, cdn := m.open("", "cdn.example")
	a.Close()
	m.now = m.now.Add(time.Hour)
	m.try("a connection is open", "", "cdn.example", tun)
	m.now = m.now.Add(time.Hour)
	cdn.Close()
	m.now = m.now.Add(4 * time.Minute)
	// Only asking does not count as a use.
	if v := m.e.Decide(m.flow("", "cdn.example")); v.Action != tun {
		t.Errorf("4 minutes after: %+v", v)
	}
	// Known by its address alone too.
	if v := m.e.Decide(Flow{Dst: m.addr("cdn.example"), Network: "tcp", Port: 443, Sessions: m.s}); v.Action != tun {
		t.Errorf("no name: %+v", v)
	}
	// But not under another site's name.
	if v := m.e.Decide(Flow{Names: []string{"else.example"}, Dst: m.addr("cdn.example"), Network: "tcp", Port: 443, Sessions: m.s}); v.Action != direct {
		t.Errorf("another site there: %+v", v)
	}
	m.now = m.now.Add(2 * time.Minute)
	got, c := m.open("", "cdn.example")
	if got != direct {
		t.Error("6 minutes after:", got)
	}
	// The connection made since does not bring it back.
	m.try("while the direct one is open", "", "cdn.example", direct)
	c.Close()
	m.try("after it", "", "cdn.example", direct)
}

func TestOnLookup(t *testing.T) {
	m := newSim(t, "route[ttl=2m;onlookup=1]:x.example")
	m.lookup("", "x.example")
	got, c := m.open("", "x.example")
	if got != tun {
		t.Error("looked up:", got)
	}
	m.now = m.now.Add(3 * time.Minute)
	m.try("connections do not renew it", "", "x.example", direct)
	c.Close()
	m.try("nor their end", "", "x.example", direct)
	m.lookup("", "x.example")
	m.try("looked up again", "", "x.example", tun)
}

func TestPermanent(t *testing.T) {
	m := newSim(t, "drop[ttl=-1;set=toggle]:x.example", "if:a.example;then:route[ttl=-1]:y.example")
	changes := 0
	m.s.OnChange = func() { changes++ }
	m.lookup("", "x.example")
	m.now = m.now.Add(1000 * time.Hour)
	m.try("on", "", "x.example", block)
	m.try("connections do not switch it", "", "x.example", block)
	_, a := m.open("", "a.example")
	m.lookup("", "y.example")
	a.Close()
	if changes != 2 {
		t.Error("changes:", changes)
	}

	// Kept over a restart.
	kept := m.s.Permanent()
	if len(kept) != 2 {
		t.Fatal(kept)
	}
	m.s = NewSessions()
	m.s.Now = func() time.Time { return m.now }
	m.s.Load(kept)
	m.s.OnChange = func() { changes++ }
	m.try("x restarted", "", "x.example", block)
	m.try("y restarted", "", "y.example", tun)
	m.lookup("", "x.example")
	m.try("off", "", "x.example", direct)
	if changes != 3 || len(m.s.Permanent()) != 1 {
		t.Error("changes:", changes, m.s.Permanent())
	}

	// A rule that is gone decides nothing.
	m.rules("y.example.org")
	m.try("rule removed", "", "y.example", direct)
}

func TestShareGlobal(t *testing.T) {
	m := newSim(t, "if:a.example;then:route[share=global]:cdn.example")
	m.try("before", "tv", "cdn.example", direct)
	_, a := m.open("phone", "a.example")
	defer a.Close()
	m.try("phone", "phone", "cdn.example", tun)
	m.try("tv", "tv", "cdn.example", tun)
	m.try("this computer", "", "cdn.example", tun)
	m.now = m.now.Add(ruleset.SessionTTL + time.Second)
	m.try("ended", "tv", "cdn.example", direct)
}

// Asking (the app's test) changes nothing.
func TestAskingRemembersNothing(t *testing.T) {
	m := newSim(t, "route:x.example")
	if v := m.e.Decide(m.flow("", "x.example")); v.Action != tun {
		t.Error(v)
	}
	if _, n := m.s.Size(""); n != 0 {
		t.Error("sessions:", n)
	}
}

func TestSessionsBounded(t *testing.T) {
	m := newSim(t, "route:x.example", "drop[ttl=-1]:keep.example")
	m.lookup("", "keep.example")
	a := netip.MustParseAddr("10.0.0.0")
	for range ruleset.MaxSessions * 2 {
		a = a.Next()
		m.now = m.now.Add(time.Millisecond)
		m.e.Looked(m.s, config.App{}, "", false, []string{"x.example"}, []netip.Addr{a}, false, false)
	}
	if _, n := m.s.Size(""); n > ruleset.MaxSessions || n < ruleset.MaxSessions/2 {
		t.Error("sessions:", n)
	}
	m.try("permanent ones stay", "", "keep.example", block)
	if v := m.e.Decide(Flow{Dst: a, Network: "tcp", Port: 443, Sessions: m.s}); v.Action != tun {
		t.Error("the newest is gone")
	}
}

// What is decided for a site is not for another at the same address.
func TestSitesSharingAnAddress(t *testing.T) {
	for _, tc := range []struct{ x, y, want string }{
		{"route[ttl=-1]:x.example", "route[ttl=1m]:y.example", tun},
		{"drop[ttl=-1;set=toggle]:x.example", "drop[ttl=1m]:y.example", block},
		{"route[onlookup=1;ttl=1h]:x.example", "route:y.example", tun},
	} {
		m := newSim(t, tc.x, tc.y)
		m.addrs["y.example"] = m.addr("x.example")
		m.lookup("", "x.example")
		m.lookup("", "y.example")
		m.open("", "y.example")
		m.try(tc.x, "", "x.example", tc.want)
	}
}

// A device of this computer's server does not change what holds for the
// others.
func TestDevicesApart(t *testing.T) {
	m := newSim(t, "route[ttl=-1]:keep.example", "drop[ttl=-1;share=global]:z.example")
	m.lookup("", "keep.example")
	a := netip.MustParseAddr("10.0.0.0")
	for range ruleset.MaxSessions + 10 {
		a = a.Next()
		m.e.Looked(m.s, config.App{Device: "phone"}, "", false, []string{"z.example"}, []netip.Addr{a}, false, false)
	}
	bare := Flow{Dst: a, Network: "tcp", Port: 443, Sessions: m.s}
	if v := m.e.Decide(bare); v.Matched {
		t.Errorf("the phone's answer counts here: %+v", v)
	}
	bare.Dst = m.addr("keep.example")
	if v := m.e.Decide(bare); v.Action != tun {
		t.Errorf("pushed out: %+v", v)
	}
	if _, n := m.s.Size("phone"); n > ruleset.MaxSessions {
		t.Error(n)
	}
}

// set=0 and the other branch end what the device shared.
func TestEndsShared(t *testing.T) {
	m := newSim(t, "drop[ttl=-1;share=global]:ads.example", "drop[ttl=-1;set=0]:=ok.ads.example",
		"if:a.example;then:drop[ttl=-1;share=global]:x.example;else:drop[ttl=-1;set=0]:x.example",
		"if:a.example;then:drop[share=global]:y.example;else:route:y.example")
	m.try("ads", "", "ads.example", block)
	m.try("ok", "", "ok.ads.example", direct)
	_, a := m.open("", "a.example")
	m.try("x while a", "", "x.example", block)
	m.try("y while a", "", "y.example", block)
	m.try("x on the tv", "tv", "y.example", tun)
	a.Close()
	m.now = m.now.Add(time.Second)
	m.try("x after a", "", "x.example", direct)
	m.try("y after a", "", "y.example", tun)
}

// A changed rule text is kept too: the session counts by it.
func TestKeptWithItsRule(t *testing.T) {
	m := newSim(t, "route[ttl=-1]:y.example")
	m.lookup("", "y.example")
	changes := 0
	m.s.OnChange = func() { changes++ }
	m.lookup("", "y.example")
	if changes != 0 {
		t.Error("nothing changed")
	}
	m.rules("route[ttl=-1]:or:(y.example,z.example)")
	m.lookup("", "y.example")
	if l := m.s.Permanent(); changes != 1 || len(l) != 1 || l[0].Rule != "route[ttl=-1]:or:(y.example,z.example)" {
		t.Error(changes, l)
	}
}

// A device the policy is not for decides nothing for those it is for.
func TestUncoveredDevice(t *testing.T) {
	c := &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}},
		Policies: []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"device:tv"}, Domains: []string{"drop[share=global]:x.example"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	m := newSim(t)
	m.e = New(c, nil)
	m.lookup("phone", "x.example")
	m.lookup("", "x.example")
	for _, d := range []string{"phone", ""} {
		if _, n := m.s.Size(d); n != 0 {
			t.Errorf("%q has %d sessions", d, n)
		}
	}
	m.lookup("tv", "x.example")
	if _, n := m.s.Size("tv"); n != 2 { // its own and the shared one
		t.Errorf("%d sessions", n)
	}
}

// A session ends with its rule, not with a switch.
func TestPrune(t *testing.T) {
	const x, y, z = "drop[ttl=-1;set=toggle]:x.example", "route[ttl=-1]:y.example", "drop[ttl=-1]:z.example"
	base := func() *config.Config {
		return &config.Config{Version: 1, Tunnels: []config.Tunnel{{ID: "t", Name: "T", Type: "wireguard", Enabled: true}},
			Policies: []config.Policy{
				{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: []string{x, y}},
				{ID: 2, Name: "q", Enabled: true, Tunnels: []string{"t"}, Apps: []string{"[tag=a]:name:a"}, Domains: []string{"app[tag=a]:other.example", z}},
			}}
	}
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		want   []string
	}{
		{"nothing changed", func(*config.Config) {}, []string{x, y, z}},
		{"switched off", func(c *config.Config) { c.Policies[0].Enabled, c.Policies[1].Enabled = false, false }, []string{x, y, z}},
		{"not in the profile", func(c *config.Config) {
			c.Profiles = []config.Profile{{ID: 1, Name: "empty", Policies: []int{}}}
			c.DefaultProfile = 1
		}, []string{x, y, z}},
		{"all traffic, rules not used", func(c *config.Config) { c.Policies[0].AllTraffic = true }, []string{x, y, z}},
		{"moved to a list", func(c *config.Config) {
			c.RuleLists = []config.RuleList{{Name: "l", Domains: []string{x, y}}}
			c.Policies[0].Domains, c.Policies[0].Lists = nil, []string{"l"}
		}, []string{x, y, z}},
		{"rule removed", func(c *config.Config) { c.Policies[0].Domains = []string{y} }, []string{y, z}},
		{"rule changed", func(c *config.Config) { c.Policies[0].Domains[0] = "drop[ttl=-1]:x.example" }, []string{y, z}},
		{"policy removed", func(c *config.Config) { c.Policies = c.Policies[1:] }, []string{z}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSessions()
			changes := 0
			s.OnChange = func() { changes++ }
			at := time.Unix(1e9, 0)
			a := netip.MustParseAddr("192.0.2.1")
			s.Load([]SavedSession{
				{Policy: 1, Name: "x.example", Addr: a, Rule: x, Drop: true, At: at},
				{Policy: 1, Name: "y.example", Shared: true, Addr: a, Rule: y, At: at.Add(1)},
				{Policy: 2, Name: "z.example", Addr: a, Rule: z, Drop: true, At: at.Add(2)},
			})
			c := base()
			tc.change(c)
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			Prune(s, c)
			var got []string
			for _, v := range s.Permanent() {
				got = append(got, v.Rule)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("left %q, want %q", got, tc.want)
			}
			if (changes > 0) != (len(tc.want) < 3) {
				t.Error("changes:", changes)
			}
		})
	}
}

// Flow.NoSteps: neither the rules with sessions nor the sessions count, the
// plain rules do.
func TestNoSteps(t *testing.T) {
	m := newSim(t, "route:a.example", "drop[ttl=600]:b.example", "c.example")
	for name, plain := range map[string]bool{"a.example": false, "b.example": false, "c.example": true} {
		m.open("", name)
		f := m.flow("", name)
		if !m.e.Decide(f).Matched {
			t.Errorf("%s: no rule", name)
		}
		f.NoSteps = true
		if v := m.e.Decide(f); v.Matched != plain {
			t.Errorf("%s: %+v", name, v)
		}
		f.Names = nil
		if v := m.e.Decide(f); v.Matched {
			t.Errorf("%s, by its address: %+v", name, v)
		}
	}
}
