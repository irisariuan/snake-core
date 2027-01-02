package decide

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

func hissEngine(t *testing.T, change func(c *config.Config), rules ...string) *Engine {
	t.Helper()
	c := cfg()
	c.Policies = []config.Policy{{ID: 1, Name: "hiss", Enabled: true, Tunnels: []string{"tokyo"}, Domains: append([]string{"@rules 2"}, rules...)}}
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	if change != nil {
		change(c)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	Check(c, nil)
	return New(c, func(n int) *Prefixes { return NewPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) })
}

func TestHissFacts(t *testing.T) {
	defer func(was bool) { config.NoApps = was }(config.NoApps)
	config.NoApps = false
	curl, ssh, phone := config.App{Path: "/usr/bin/curl"}, config.App{Path: "/usr/bin/ssh"}, config.App{Device: "phone", Groups: []string{"Kids"}}
	at := netip.MustParseAddr("203.0.113.1")
	to := func(a config.App, name string) Flow {
		return Flow{App: a, Names: []string{name}, Dst: at, Network: "tcp", Port: 443}
	}
	with := func(f Flow, change func(*Flow)) Flow { change(&f); return f }
	quic := func(f *Flow) { f.Network = "udp" }
	home := func(f *Flow) { f.At = "k" }
	lookup := func(f *Flow) { f.Dst, f.Network, f.Port, f.Lookup = netip.Addr{}, "", 0, true }
	for _, x := range []struct {
		rules string
		f     Flow
		want  string
	}{
		{`app("curl") and a.example`, to(curl, "a.example"), "tunnel"},
		{`app("curl") and a.example`, to(ssh, "a.example"), "direct"},
		{`app(folder: "/usr/bin", name: "ssh")`, to(ssh, "a.example"), "tunnel"},
		{`app(folder: "/usr/bin", name: "ssh")`, to(curl, "a.example"), "direct"},
		{`app("curl") -> drop`, to(config.App{}, "a.example"), "block"}, // it could be curl
		{`app("curl") -> drop`, to(phone, "a.example"), "direct"},
		{`device("phone")`, to(phone, "a.example"), "tunnel"},
		{`device("phone")`, to(curl, "a.example"), "direct"},
		{`group("Kids") and a.example -> drop`, to(phone, "a.example"), "block"},
		{`a.example and protocol == quic -> drop`, with(to(curl, "a.example"), quic), "block"},
		{`a.example and protocol == udp -> drop`, with(to(curl, "a.example"), quic), "block"},
		{`a.example and protocol != quic -> drop`, with(to(curl, "a.example"), quic), "direct"},
		{`a.example and protocol == quic -> drop`, to(curl, "a.example"), "direct"},
		{`a.example and port == 443`, to(curl, "a.example"), "tunnel"},
		{`a.example and port in 1..80`, to(curl, "a.example"), "direct"},
		{`a.example and network("Home")`, with(to(curl, "a.example"), home), "tunnel"},
		{`a.example and network("Home")`, to(curl, "a.example"), "direct"},
		{`a.example and not network("Home")`, to(curl, "a.example"), "tunnel"},
		{`a.example and not network("Home")`, with(to(curl, "a.example"), home), "direct"},
		{`a.example and network("Home") -> drop`, with(to(curl, "a.example"), func(f *Flow) { f.Unplaced = true }), "block"},
		{`a.example and network("Office") -> drop`, to(curl, "a.example"), "block"},
		{`AS64500`, with(to(curl, "a.example"), func(f *Flow) { f.Dst = netip.MustParseAddr("192.0.2.9") }), "tunnel"},
		// A lookup goes where the connections may, and is of the app that asks.
		{`a.example and port == 443`, with(to(curl, "a.example"), lookup), "tunnel"},
		{`app("curl")`, with(to(ssh, "a.example"), lookup), "direct"},
		{`app("curl")`, with(to(config.App{}, "a.example"), lookup), "direct"},
	} {
		e := hissEngine(t, nil, x.rules)
		if v := e.Decide(x.f); v.Action != x.want {
			t.Errorf("%s: %s by %q, want %s", x.rules, v.Action, v.Rule, x.want)
		}
	}
	// Where nothing ever tells the app, a rule for one is for no connection.
	config.NoApps = true
	if v := hissEngine(t, nil, `app("curl") -> drop`).Decide(to(config.App{}, "a.example")); v.Action != "direct" {
		t.Error("unknown app:", v)
	}
}

// Rules, lists and the policy's settings together.
func TestHissPolicy(t *testing.T) {
	flow := func(name string) Flow {
		return Flow{App: config.App{Path: "/usr/bin/curl"}, Names: []string{name}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 853}
	}
	list := func(c *config.Config) {
		c.RuleLists = []config.RuleList{{Name: "old", Domains: []string{"drop:ads.example", "!bank.example", "listed.example"}}}
		c.Policies[0].Lists = []string{"old"}
	}
	apps := func(c *config.Config) { c.Policies[0].Apps = []string{"name:ssh"} }
	mine := func(c *config.Config) { c.Policies[0].Apps = []string{"name:curl"} }
	dot := func(c *config.Config) { c.Policies[0].Leak = config.Leak{BlockDoT: config.Ptr(true), OwnDoT: true} }
	for _, x := range []struct {
		rules, name string
		change      func(*config.Config)
		want, rule  string
	}{
		{"a.example\n**.example -> route", "ads.example", list, "block", "ads.example -> drop"},
		{"**", "bank.example", list, "direct", ""},
		{"a.example", "listed.example", list, "tunnel", "listed.example"},
		{"**", "a.example", apps, "direct", ""},
		{"b.example -> drop", "a.example", mine, "tunnel", "app"},
		{"b.example -> drop", "b.example", mine, "block", "b.example -> drop"},
		{"b.example", "a.example", mine, "direct", ""},
		{"", "a.example", mine, "tunnel", "app"},
		{"b.example -> drop", "a.example", func(c *config.Config) { c.Policies[0].AllTraffic, c.Policies[0].AllTrafficRules = true, true }, "tunnel", RuleAll},
		{"b.example -> drop", "b.example", func(c *config.Config) { c.Policies[0].AllTraffic = true }, "tunnel", RuleAll},
		// Leak protection is for those that the policy is about.
		{"b.example", "a.example", dot, "block", "leak:dot"},
		{`app("curl") and b.example`, "a.example", dot, "block", "leak:dot"},
		{`app("ssh") and b.example`, "a.example", dot, "direct", ""},
		{"", "a.example", dot, "block", "leak:dot"},
		{"!b.example", "a.example", dot, "block", "leak:dot"},
	} {
		v := hissEngine(t, x.change, strings.Split(x.rules, "\n")...).Decide(flow(x.name))
		if v.Action != x.want || v.Rule != x.rule {
			t.Errorf("%q %s: %s by %q, want %s by %q", x.rules, x.name, v.Action, v.Rule, x.want, x.rule)
		}
	}
	if on := hissEngine(t, nil, `app("ssh") and b.example`).Candidates(config.App{Path: "/usr/bin/curl"}, ""); len(on) != 0 {
		t.Error("a candidate for another app:", on)
	}
}

func TestHissRemembers(t *testing.T) {
	flow := func(name string) Flow {
		return Flow{App: config.App{Path: "/usr/bin/curl"}, Names: []string{name}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443, Opening: true}
	}
	c := cfg()
	c.Policies = []config.Policy{{ID: 1, Name: "hiss", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"@rules 2", "var out = false", `on leave("Home") -> set($out, true)`, `on join("Home") -> set($out, false)`,
		"a.example and $out", "on lookup(b.example) -> route(for: 10m)", "c.example -> drop(dns: true)"}}}
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e, s := New(c, nil), NewSessions()
	is := func(name, want string) {
		t.Helper()
		f := flow(name)
		f.Sessions = s
		if v := e.Decide(f); v.Action != want {
			t.Errorf("%s: %s, want %s", name, v.Action, want)
		}
	}
	is("a.example", "direct")
	e.Joined(s, "k", "")
	is("a.example", "tunnel")
	e.Joined(s, "", "k")
	is("a.example", "direct")
	is("b.example", "direct")
	e.Looked(s, config.App{}, "", false, []string{"b.example"}, []netip.Addr{netip.MustParseAddr("203.0.113.1")}, false, false)
	is("b.example", "tunnel")
	Prune(s, c)
	is("b.example", "tunnel")
	if _, no := e.RefusesLookup(Flow{Names: []string{"c.example"}, Sessions: s}); !no {
		t.Error("dns: true answers the lookup")
	}
	// Its rule for the lookup comes before what another policy says of the name.
	c.Policies = append(c.Policies, config.Policy{ID: 2, Name: "two", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"@rules 2", "b.example -> drop(dns: true)"}})
	if _, no := New(c, nil).RefusesLookup(Flow{Names: []string{"b.example"}, Sessions: NewSessions()}); no {
		t.Error("the lookup that the first policy waits for is refused")
	}
	// What nobody knows yet does not answer it.
	first := c.Policies[0]
	c.Policies[0].Domains = []string{"@rules 2", `b.example and network("Home")`}
	if _, no := New(c, nil).RefusesLookup(Flow{Names: []string{"b.example"}, Unplaced: true, Sessions: NewSessions()}); !no {
		t.Error("the lookup is answered for a rule that may not fit")
	}
	c.Policies[0] = first
	c.Policies[0].Domains = slices.Delete(slices.Clone(c.Policies[0].Domains), 5, 6)
	Prune(s, c)
	is("b.example", "direct")
}

// With a mistake that got past the check nothing goes past the policy.
func TestHissMistake(t *testing.T) {
	c := cfg()
	c.Policies = []config.Policy{{ID: 1, Name: "hiss", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"@rules 2", "a.example -> dorp"}}}
	e := New(c, nil)
	for _, f := range []Flow{{Names: []string{"b.example"}, Dst: netip.MustParseAddr("203.0.113.1")}, {Dst: netip.MustParseAddr("2001:db8::1")}} {
		if v := e.Decide(f); v.Action != "block" {
			t.Error(v)
		}
	}
	if len(e.Unsupported) != 1 || !strings.Contains(e.Unsupported[0], "mistake") {
		t.Error(e.Unsupported)
	}
	c.Policies[0].Domains, c.Policies[0].MITM = []string{"@rules 2", "a.example"}, []string{"@rules 2", "a.example -> dorp"}
	if e := New(c, nil); len(e.Unsupported) != 1 || !strings.Contains(e.Unsupported[0], "opens no site") {
		t.Error(e.Unsupported)
	}
}

// The times of all policies are taken in order, and for one moment on wins.
func TestClock(t *testing.T) {
	c := config.Default()
	v2 := func(id int, name string, on bool, lines ...string) {
		c.Policies = append(c.Policies, config.Policy{ID: id, Name: name, Enabled: on, Domains: append([]string{"@rules 2"}, lines...)})
	}
	v2(1, "one", true, `on time(08:00) -> turn_off("a")`, `on time(09:00) -> turn_off("b")`, `on time(09:00) -> turn_on("two")`)
	v2(2, "a", true, `on time(08:00) and not network("Home") -> turn_on("a")`, `on time(07:00) -> turn_on("b"), turn_on("nobody")`)
	v2(3, "b", false, `on time(08:30) -> turn_off("own")`, `on time(09:30) -> turn_on("own")`)
	v2(4, "two", false)
	v2(5, "two", false)
	v2(6, "own", true)
	v2(7, "own", true)
	c.Policies[6].From = &config.Origin{}
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	e := New(c, nil)
	day := time.Date(2026, 3, 5, 0, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		at       string
		unplaced bool
		want     []Turn
	}{
		{"", false, []Turn{{2, true}, {3, false}, {6, false}}},
		{"k", false, []Turn{{2, false}, {3, false}, {6, false}}},
		{"", true, []Turn{{2, false}, {3, false}, {6, false}}}, // where it is is not known
	} {
		if got, _ := e.Clock(NewSessions(), day, day.Add(12*time.Hour), x.at, x.unplaced); !slices.Equal(got, x.want) {
			t.Errorf("%+v: %v", x, got)
		}
	}
	if said := strings.Join(e.Unsupported, "\n"); !strings.Contains(said, `"nobody": no policy`) || !strings.Contains(said, `"two": several`) {
		t.Error(said)
	}
}

// A policy that is turned on goes on by the clock, whichever exit it has in the
// profile.
func TestClockExits(t *testing.T) {
	c := config.Default()
	c.Exits = []config.Exit{{ID: "x"}, {ID: "y"}, {ID: "z"}}
	for id, line := range []string{`on time(08:00) -> turn_on("b")`, `on time(09:00) -> turn_on("c")`, "a.example -> drop"} {
		c.Policies = append(c.Policies, config.Policy{ID: id + 1, Name: string(rune('a' + id)), Exit: "x", Domains: []string{"@rules 2", line}})
	}
	c.Profiles = []config.Profile{
		{ID: 1, Name: "p", Policies: []int{1}, Exits: map[int]string{2: "z"}},
		{ID: 2, Name: "q", Policies: []int{2}, Exits: map[int]string{2: "x"}},
		{ID: 3, Name: "r", Policies: []int{2}, Exits: map[int]string{2: "y"}},
	}
	c.DefaultProfile, c.ProfileSwitches = 1, true
	day := time.Date(2026, 3, 5, 0, 0, 0, 0, time.UTC)
	if got, prof := New(c, nil).Clock(NewSessions(), day, day.Add(12*time.Hour), "", false); prof != 1 || !slices.Equal(got, []Turn{{2, true}, {3, true}}) {
		t.Error(got, prof)
	}
}

// Rules of a policy and its list that say different things for one connection are refused
// when a person saves them. A list that came to it by itself blocks what both are for.
func TestClashes(t *testing.T) {
	with := func(policy, list string) *config.Config {
		c := config.Default()
		c.RuleLists = []config.RuleList{{Name: "l", Domains: strings.Split(list, "\n")}}
		c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: strings.Split(policy, "\n"), Lists: []string{"l"}}}
		return c
	}
	was := with("@rules 2.1\na.example -> redirect(x.example)", "@rules 2.1\nb.example -> redirect(y.example)")
	now := with(strings.Join(was.Policies[0].Domains, "\n"), "@rules 2.1\na.example -> redirect(y.example)")
	err := RefuseClashes(now, was)
	if err == nil || !strings.Contains(err.Error(), `"a.example -> redirect(x.example)" and "a.example -> redirect(y.example)"`) {
		t.Error(err)
	}
	if err := errors.Join(RefuseClashes(was, config.Default()), RefuseClashes(now, now), now.Validate()); err != nil {
		t.Error(err)
	}
	for _, x := range [][2]string{
		{"@rules 2.1\na.example -> redirect(x.example), prioritize(1)", "@rules 2.1\na.example -> redirect(y.example)"},
		{"@rules 2.1\na.example -> drop", "@rules 2.1\na.example -> redirect(y.example)"},
		{"@rules 2\na.example -> redirect(x.example)", "@rules 2\na.example -> redirect(y.example)"},
	} {
		if err := RefuseClashes(with(x[0], x[1]), was); err != nil {
			t.Error(x, err)
		}
	}
	// So do the MITM rules of both.
	tab := with("@rules 2.1\na.example\n@place mitm {\n  a.example -> rewrite(\"/a\")\n}", "@rules 2.1\n@place mitm\na.example -> rewrite(\"/b\")")
	if err := RefuseClashes(tab, was); err == nil || !strings.Contains(err.Error(), `/a`) || !strings.Contains(err.Error(), `/b`) {
		t.Error(err)
	}
	for _, lookup := range []bool{false, true} {
		v := New(now, nil).Decide(Flow{Names: []string{"a.example"}, Network: "tcp", Port: 443, Lookup: lookup})
		if v.Against != "a.example -> redirect(y.example)" || v.Rule != "a.example -> redirect(x.example)" || v.Action != config.ActionBlock && !v.Blocked {
			t.Errorf("%v: %+v", lookup, v)
		}
	}
	if v := New(was, nil).Decide(Flow{Names: []string{"a.example"}, Network: "tcp", Port: 443}); v.Against != "" || v.Redirect != "x.example" {
		t.Errorf("%+v", v)
	}
}

// Rules turn policies on and off where the device comes onto a network or leaves it.
func TestSwitches(t *testing.T) {
	c := config.Default()
	c.Routers = []config.Router{{Key: "k", Name: "Home", Tunnel: "t"}, {Key: "o", Name: "Office"}}
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}, {ID: "u", Type: config.TypeWireGuard}}
	rules := func(lines ...string) []string { return append([]string{"@rules 2.1"}, lines...) }
	c.Policies = []config.Policy{
		{ID: 1, Name: "switches", Enabled: true, Tunnels: []string{"t"}, Domains: rules(`on join("Home") -> turn_off("VPN"), turn_on("Direct")`, `on leave("Home") -> turn_on("VPN")`, `on join("Office") -> turn_off("VPN")`)},
		{ID: 2, Name: "VPN", Tunnels: []string{"u"}, Domains: rules("a.example")},
		{ID: 3, Name: "Direct", Action: config.ActionDirect, Domains: rules("b.example")},
		{ID: 4, Name: "off", Tunnels: []string{"t"}, Domains: rules(`on join("Office") -> turn_on("Direct")`)},
		{ID: 5, Name: "rest", Enabled: true, Tunnels: []string{"t"}, Domains: rules("b.example")},
	}
	if err := errors.Join(c.Validate(), RefuseSave(c, config.Default())); err != nil {
		t.Fatal(err)
	}
	e := New(c, nil)
	for _, x := range []struct {
		from, to string
		want     []Turn
	}{
		{"", "", nil},
		{"", "k", []Turn{{2, false}, {3, true}}},
		{"k", "", []Turn{{2, true}}},
		{"k", "o", []Turn{{2, true}}}, // on wins
		{"", "o", []Turn{{2, false}}},
	} {
		if got, prof := e.Joined(NewSessions(), x.from, x.to); !slices.Equal(got, x.want) || prof != 0 {
			t.Errorf("%q to %q: %v", x.from, x.to, got)
		}
	}
	to := func(name string, unplaced bool) int {
		return e.Decide(Flow{Names: []string{name}, Network: "tcp", Port: 443, Unplaced: unplaced}).Policy
	}
	if to("a.example", false) != 0 || to("a.example", true) != 2 {
		t.Error("a policy that could be on does not count as on, or counts always")
	}
	if to("b.example", true) != 5 {
		t.Error("a policy that goes out directly counts as on before it is known where the device is")
	}
	if !e.Lifts("u") || e.Lifts("t") {
		t.Error("the tunnels that do not run")
	}

	// What can never be right is refused when it is saved, and does nothing if it is there.
	c.Policies[3].Enabled, c.Policies[3].Domains = true, rules(`on leave("Home") -> turn_on("Direct")`)
	err := RefuseSave(c, config.Default())
	if err == nil || !strings.Contains(err.Error(), "goes out directly") || RefuseSave(c, c) != nil || c.Validate() != nil {
		t.Error(err)
	}
	e = New(c, nil)
	if got, _ := e.Joined(NewSessions(), "k", ""); !slices.Equal(got, []Turn{{2, true}}) || !strings.Contains(strings.Join(e.Unsupported, "\n"), "goes out directly") {
		t.Error(got, e.Unsupported)
	}
	c.Policies[3].Domains = rules(`on join("Home") -> turn_off("off")`)
	if err := RefuseSave(c, config.Default()); err == nil || !strings.Contains(err.Error(), "turn itself off") {
		t.Error(err)
	}
}

// The exit that a policy has in the running profile counts, also where it is off so far.
func TestSwitchesExits(t *testing.T) {
	c := config.Default()
	c.Routers = []config.Router{{Key: "k", Name: "Home"}, {Key: "o", Name: "Office"}}
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard}, {ID: "h", Type: config.TypeWireGuard}}
	c.Exits = []config.Exit{{ID: "t", Name: "t", Kind: config.ExitTunnels, Tunnels: []string{"t"}}, {ID: "h", Name: "h", Kind: config.ExitTunnels, Tunnels: []string{"h"}}, {ID: "d", Name: "d", Kind: config.ExitDirect}}
	c.Policies = []config.Policy{
		{ID: 1, Name: "switches", Exit: "t", Enabled: true, Domains: []string{"@rules 2.1", `on leave("Home") -> turn_on("VPN")`}},
		{ID: 2, Name: "VPN", Exit: "t", Enabled: true, Domains: []string{"@rules 2.1", "a.example"}},
	}
	c.Profiles = []config.Profile{{ID: 1, Name: "p", Policies: []int{1}, Exits: map[int]string{2: "h"}}}
	c.DefaultProfile, c.ProfileSwitches = 1, true
	e := New(c, nil)
	if v := e.Decide(Flow{Names: []string{"a.example"}, Network: "tcp", Port: 443, Unplaced: true}); !slices.Equal(v.Tunnels, []string{"h"}) || !e.Lifts("h") {
		t.Errorf("%+v", v)
	}
	for _, to := range []string{"", "o"} {
		if got, prof := e.Joined(NewSessions(), "k", to); prof != 1 || !slices.Equal(got, []Turn{{2, true}}) {
			t.Errorf("to %q: %v", to, got)
		}
	}
	if err := RefuseSave(c, config.Default()); err != nil {
		t.Error(err)
	}
	c.Profiles = append(c.Profiles, config.Profile{ID: 2, Name: "home", Policies: []int{1}, Routers: []string{"k"}, Exits: map[int]string{2: "d"}})
	if err := RefuseSave(c, config.Default()); err != nil {
		t.Error("a profile for the router's own network:", err)
	}
	c.Profiles[0].Exits[2] = "d"
	if got, _ := New(c, nil).Joined(NewSessions(), "k", ""); len(got) != 0 || RefuseSave(c, config.Default()) == nil {
		t.Error("it is turned on where it goes out directly", got)
	}
}

// MITM rules alone count for what no policy takes, wherever they stand.
func TestRestOneText(t *testing.T) {
	const tab = "@rules 2.1\n@place mitm\ny.example"
	for _, lists := range [][]string{nil, {"l"}} {
		c := config.Default()
		c.RuleLists = []config.RuleList{{Name: "l", Domains: strings.Split(tab, "\n")}}
		c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: strings.Split(tab, "\n"), Lists: lists}}
		if lists != nil {
			c.Policies[0].Domains = []string{"@rules 2.1"}
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		e := New(c, nil)
		if got := e.Rest(""); got != 1 || e.Decide(Flow{Names: []string{"y.example"}}).Policy != 0 {
			t.Errorf("%v: %d", lists, got)
		}
	}
}
