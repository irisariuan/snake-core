package config

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// randomConfig is valid settings from before exits, and the places a device
// with them can be at.
func randomConfig(t *testing.T, r *rand.Rand) (*Config, []string) {
	pick := func(s ...string) string { return s[r.Intn(len(s))] }
	flag := func() *bool {
		switch r.Intn(3) {
		case 0:
			return nil
		case 1:
			return Ptr(true)
		}
		return Ptr(false)
	}
	tunnels := func(least int) []string {
		all := []string{"t1", "t2", "t3"}
		r.Shuffle(3, func(i, j int) { all[i], all[j] = all[j], all[i] })
		return all[:least+r.Intn(3-least)]
	}
	leak := func() Leak {
		l := Leak{DNSServer: pick("", "", "9.9.9.9", DNSAnnounced), BlockDoT: flag(), BlockDoH: flag(), BlockQUIC: flag(), WebRTC: flag(), DoHCanary: flag(), IPv6: pick("", LeakIPv6Tunnel, LeakIPv6Block)}
		l.OwnDoT, l.OwnDoH = r.Intn(2) == 0, r.Intn(2) == 0
		return l
	}
	for {
		c := &Config{Version: 1, Mode: pick(ModeIsolated, ModeConnected), BlockDoT: pick("", BlockAlways, BlockNever),
			Global: Settings{Tunnels: tunnels(r.Intn(2)), KillSwitch: flag(), Leak: leak()}}
		for _, id := range []string{"t1", "t2", "t3"} {
			c.Tunnels = append(c.Tunnels, Tunnel{ID: id, Name: "Tunnel " + id, Type: TypeWireGuard, Enabled: true})
		}
		ats := []string{""}
		for j := range r.Intn(4) {
			k := fmt.Sprint("r", j)
			ats = append(ats, k)
			c.Routers = append(c.Routers, Router{Key: k, Name: pick("Flat", "Office"), Tunnel: pick("", "t1")})
		}
		place := func(router bool) Place {
			a := []string{ActionTunnel, ActionDirect, ActionBlock}
			if len(c.Routers) > 0 {
				a = append(a, ActionVia)
			}
			if router {
				a = append(a, "", PlaceRouterDecides, PlaceRouterPolicy)
			}
			p := Place{Action: pick(a...)}
			switch p.Action {
			case ActionVia:
				p.Via = ats[1+r.Intn(len(c.Routers))]
			case PlaceRouterPolicy:
				p.RouterPolicy, p.RouterTunnel = pick("A", "B"), pick("", "x")
			}
			return p
		}
		c.Folders = []Folder{{Name: "F", Settings: Settings{Tunnels: tunnels(0), KillSwitch: flag(), Leak: leak()}, Off: r.Intn(5) == 0}}
		for id := 1; id <= 1+r.Intn(4); id++ {
			a := place(false)
			p := Policy{ID: id, Name: fmt.Sprint(id), Enabled: r.Intn(3) > 0, Action: a.Action, Via: a.Via, ViaFallback: pick("", FallbackTunnels, FallbackBlock),
				Tunnels: tunnels(0), KillSwitch: flag(), Selection: pick("", SelectLatency), Country: pick("", "", "JP"), Leak: leak(),
				Folder: pick("", "F"), OtherRouters: place(true), AtRouters: map[string]Place{}}
			if r.Intn(8) == 0 {
				p.Missing = []Missing{{Kind: MissingTunnel, ID: "gone", Name: "Gone"}}
			}
			for _, at := range ats[1:] {
				if r.Intn(2) == 0 {
					p.AtRouters[at] = place(true)
				}
			}
			c.Policies = append(c.Policies, p)
		}
		free := slices.Clone(ats[1:])
		for id := 1; id <= r.Intn(4); id++ {
			p := Profile{ID: id, Name: fmt.Sprint("Profile ", id)}
			for _, x := range c.Policies {
				if r.Intn(2) == 0 {
					p.Policies = append(p.Policies, x.ID)
				}
			}
			n := r.Intn(1 + len(free))
			p.Routers, free = free[:n], free[n:]
			c.Profiles = append(c.Profiles, p)
		}
		if len(c.Profiles) > 0 && r.Intn(2) == 0 {
			c.DefaultProfile = 1
		}
		if c.Validate() == nil {
			return c, ats
		}
	}
}

func copied(t *testing.T, c *Config) *Config {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out := &Config{}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
	return out
}

// answer is what a policy does at a place while prof runs, as text.
func answer(c *Config, own Policy, at string, prof *Profile) string {
	if !c.On(own, prof) {
		return "off"
	}
	p := c.EffectiveIn(own, prof)
	pl := c.PlaceOf(p, at)
	tunnels := fmt.Sprint(p.Tunnels, p.Selection, p.Country, contents(p.Missing), On(p.KillSwitch))
	full := contents(p.Leak.plain())
	l := p.Leak.plain()
	kill := On(p.KillSwitch)
	if c.BlockDoT != BlockAlways {
		l.OwnDoT = false
	}
	speaks := fmt.Sprint(l.OwnDoT, l.OwnDoT && On(l.BlockDoT), l.DoHCanary == nil, On(l.DoHCanary), On(l.WebRTC))
	switch pl.Action {
	case ActionTunnel:
		if len(p.Tunnels) == 0 && len(p.Missing) == 0 {
			pl.Action = ActionDirect
			if kill {
				pl.Action = ActionBlock
			}
			break
		}
		return "tunnel " + tunnels + full
	case ActionVia:
		there := c.PlaceOf(p, pl.Via)
		if there.Action != PlaceRouterPolicy {
			there = Place{} // only what it names is shown and used
		}
		if p.ViaFallback == FallbackBlock {
			tunnels = "block"
		}
		return fmt.Sprint("via ", pl.Via, there, tunnels, full)
	}
	if pl.Action == ActionDirect {
		kill = true // it only says what happens while paused
	}
	if (pl.Action == PlaceRouterPolicy || pl.Action == PlaceRouterDecides) && p.Action == ActionVia && p.Via == at && p.ViaFallback == FallbackBlock {
		kill = true // an exit blocks then on the router's network too
	}
	return fmt.Sprint(pl, speaks, kill)
}

// Where every policy's connections go stays the same when its settings
// become exits, and again when they are saved and read by a program that
// knows no exits.
func TestExitsChangeNothing(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	n, exits, profiles := 0, 0, 0
	for range 6000 {
		c, ats := randomConfig(t, r)
		x := copied(t, c)
		x.UseExits = true
		if err := x.Validate(); err != nil {
			t.Fatalf("%v\n%s", err, contents(c))
		}
		exits += len(x.Exits)
		profiles += len(x.Profiles) - len(c.Profiles)
		again := copied(t, x)
		if err := again.Validate(); err != nil || contents(again) != contents(x) {
			t.Fatalf("not the same when checked again: %v\n%s\n%s", err, contents(x), contents(again))
		}
		// An older helper reads it.
		old := copied(t, x)
		old.UseExits, old.Exits = false, nil
		for i := range old.Policies {
			old.Policies[i].Exit = ""
		}
		for i := range old.Profiles {
			old.Profiles[i].Exits = nil
		}
		if err := old.Validate(); err != nil {
			t.Fatalf("an older helper: %v\n%s", err, contents(old))
		}
		for _, at := range ats {
			was, _ := c.ProfileAt(at)
			is, _ := x.ProfileAt(at)
			for i, p := range c.Policies {
				n++
				want, got := answer(c, p, at, was), answer(x, x.Policies[i], at, is)
				if want != got {
					t.Fatalf("policy %d at %q:\n%s\nwith exits:\n%s\n%s\n%s", p.ID, at, want, got, contents(c), contents(x))
				}
			}
		}
	}
	t.Logf("%d answers, %d exits, %d profiles more", n, exits, profiles)
}

func exitsConfig(t *testing.T) *Config {
	c := &Config{Version: 1, Mode: ModeConnected, UseExits: true,
		Tunnels:  []Tunnel{{ID: "a", Name: "Tokyo", Type: TypeWireGuard}, {ID: "b", Name: "Office", Type: TypeOpenVPN}},
		Routers:  []Router{{Key: "R", Name: "Flat", Tunnel: "a"}},
		Policies: []Policy{{ID: 1, Name: "Browsers", Enabled: true, Tunnels: []string{"a"}, AtRouters: map[string]Place{"R": {Action: PlaceRouterPolicy, RouterPolicy: "Tokyo Apps"}}}, {ID: 2, Name: "Work", Enabled: true, Tunnels: []string{"b"}, OtherRouters: Place{Action: ActionTunnel}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMakeExits(t *testing.T) {
	c := exitsConfig(t)
	var names []string
	for _, e := range c.Exits {
		names = append(names, e.Name)
	}
	if !slices.Equal(names, []string{"Tokyo", "Office", "Flat: Tokyo Apps"}) {
		t.Errorf("exits %q", names)
	}
	if len(c.Profiles) != 2 || c.Profiles[0].Name != "Away" || c.DefaultProfile != c.Profiles[0].ID || c.Profiles[1].Name != "Flat" || !slices.Equal(c.Profiles[1].Routers, []string{"R"}) {
		t.Errorf("profiles %+v", c.Profiles)
	}
	// Another device makes the same ones.
	if again := exitsConfig(t); c.Profiles[0].UID == "" || c.Profiles[0].UID == c.Profiles[1].UID || again.Profiles[0].UID != c.Profiles[0].UID || again.Profiles[1].UID != c.Profiles[1].UID {
		t.Errorf("profiles %+v and %+v", c.Profiles, again.Profiles)
	}
	// Also when it saved its routers in another order.
	var two []*Config
	for _, keys := range [][]string{{"R", "S"}, {"S", "R"}} {
		x := &Config{Version: 1, Mode: ModeConnected, UseExits: true, Tunnels: []Tunnel{{ID: "a", Name: "Tokyo", Type: TypeWireGuard}},
			Policies: []Policy{{ID: 1, Name: "Browsers", Enabled: true, Tunnels: []string{"a"}, OtherRouters: Place{Action: ActionDirect}}}}
		for _, key := range keys {
			x.Routers = append(x.Routers, Router{Key: key, Name: "Router " + key})
		}
		if err := x.Validate(); err != nil {
			t.Fatal(err)
		}
		two = append(two, x)
	}
	if a, b := two[0].Profiles, two[1].Profiles; len(a) != 2 || !slices.EqualFunc(a, b, func(a, b Profile) bool {
		return a.UID == b.UID && a.Name == b.Name && slices.Equal(a.Routers, b.Routers)
	}) {
		t.Errorf("profiles %+v and %+v", a, b)
	}
	if x := c.Profiles[1].Exits; len(x) != 1 || x[1] != "e3" {
		t.Errorf("exits of the router's profile %v", x)
	}
	// One place for all: no profile is needed.
	c = &Config{UseExits: true, Tunnels: c.Tunnels, Policies: []Policy{{ID: 1, Name: "All", Enabled: true, Tunnels: []string{"a"}}, {ID: 2, Name: "None", Action: ActionDirect}}}
	if err := c.Validate(); err != nil || len(c.Profiles) != 0 || c.Policies[0].Exit != "e1" || c.Policies[1].Exit != ExitDirect {
		t.Errorf("%v %+v", err, c)
	}
}

// "Else blocked" is true on the router's own network as well, where only the
// kill switch says so.
func TestElseBlockedAtHome(t *testing.T) {
	c := &Config{Version: 1, UseExits: true, Routers: []Router{{Key: "R", Name: "Flat"}},
		Policies: []Policy{{ID: 1, Name: "P", Enabled: true, Action: ActionVia, Via: "R", ViaFallback: FallbackBlock, KillSwitch: Ptr(false),
			AtRouters: map[string]Place{"R": {Action: PlaceRouterPolicy, RouterPolicy: "Work"}}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.EffectiveIn(c.Policies[0], nil)
	if pl := c.PlaceOf(p, "R"); pl.Action != PlaceRouterPolicy || !On(p.KillSwitch) || !On(c.Policies[0].KillSwitch) {
		t.Errorf("%+v, kill switch %v, for older programs %v", pl, On(p.KillSwitch), On(c.Policies[0].KillSwitch))
	}
}

// What this device lacks blocks here; the exit made of the policy has no kill
// switch of its own for it.
func TestMissingIsNoKillSwitch(t *testing.T) {
	for _, kill := range []bool{false, true} {
		c := &Config{Version: 1, UseExits: true, Global: Settings{KillSwitch: Ptr(true)}, Folders: []Folder{{Name: "F", Settings: Settings{KillSwitch: Ptr(kill)}}},
			Policies: []Policy{{ID: 1, Name: "P", Enabled: true, Folder: "F", Missing: []Missing{{Kind: MissingTunnel, ID: "x", Name: "X"}}}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(c.Exits) != 1 || c.Exits[0].KillSwitch != kill || !On(c.EffectiveIn(c.Policies[0], nil).KillSwitch) {
			t.Errorf("%v: %+v", kill, c.Exits)
		}
	}
}

// A program from before exits changes one policy: the others keep theirs.
func TestKeepExits(t *testing.T) {
	for _, drops := range []bool{true, false} {
		was := exitsConfig(t)
		was.Exits[1].Name = "Work way"
		c := copied(t, was)
		if drops { // it does not send what it does not know
			c.UseExits, c.Exits = false, nil
			for i := range c.Policies {
				c.Policies[i].Exit = ""
			}
			for i := range c.Profiles {
				c.Profiles[i].Exits = nil
			}
		}
		c.Policies[0].Tunnels = []string{"b", "a"}
		c.Policies[1].Name = "Office"
		c.KeepExits(was)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if e, _ := c.Exit(c.Policies[0].Exit); !slices.Equal(e.Tunnels, []string{"b", "a"}) {
			t.Errorf("drops %v: the changed policy goes by %+v", drops, e)
		}
		if e, _ := c.Exit(c.Policies[1].Exit); e.Name != "Work way" {
			t.Errorf("drops %v: the other one goes by %+v", drops, e)
		}
		if e, _ := c.Exit(c.Policies[0].ExitIn(c.automatic("R"))); e.RouterPolicy != "Tokyo Apps" {
			t.Errorf("drops %v: at the router %+v", drops, e)
		}
	}
	// One that knows them is taken at its word.
	was := exitsConfig(t)
	c := copied(t, was)
	c.ExitsKnown, c.Policies[0].Exit, c.Policies[0].Tunnels = true, ExitDirect, []string{"b"}
	c.KeepExits(was)
	if err := c.Validate(); err != nil || c.Policies[0].Exit != ExitDirect || c.Policies[0].Action != ActionDirect || c.ExitsKnown {
		t.Errorf("%v %+v", err, c.Policies[0])
	}
}

func TestCheckExits(t *testing.T) {
	for want, change := range map[string]func(*Config){
		"unknown exit":            func(c *Config) { c.Policies[0].Exit = "x" },
		`profile "Flat": unknown`: func(c *Config) { c.Profiles[1].Exits[2] = "x" },
		"was deleted":             func(c *Config) { c.Tunnels = c.Tunnels[:1] },
		"has no tunnel":           func(c *Config) { c.Exits[0].Tunnels = nil },
		"router is not saved":     func(c *Config) { c.Exits[2].Router = "S" },
		"are called":              func(c *Config) { c.Exits[0].Name = " office" },
		"not usable":              func(c *Config) { c.Exits = append(c.Exits, Exit{ID: "direct", Name: "New"}) },
		"kind":                    func(c *Config) { c.Exits[0].Kind = "x" },
	} {
		c := exitsConfig(t)
		change(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	// One that nothing uses may be empty.
	c := exitsConfig(t)
	c.Exits = append(c.Exits, Exit{ID: "new", Name: "New"})
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

// older is c as a program from before exits sends it: without what it does
// not know.
func older(t *testing.T, c *Config) *Config {
	t.Helper()
	c = copied(t, c)
	c.UseExits, c.Exits = false, nil
	for i := range c.Policies {
		c.Policies[i].Exit = ""
	}
	for i := range c.Profiles {
		c.Profiles[i].Exits = nil
	}
	return c
}

// oneExit is a policy with the exit away at home, and the exit there on the
// network of the router R.
func oneExit(away, there string) *Config {
	return &Config{Version: 1, UseExits: true,
		Tunnels: []Tunnel{{ID: "a", Name: "A", Type: TypeWireGuard}, {ID: "b", Name: "B", Type: TypeWireGuard}},
		Routers: []Router{{Key: "R", Name: "Flat", Tunnel: "a"}},
		Exits: []Exit{{ID: "open", Name: "Open", Tunnels: []string{"b"}}, {ID: "kill", Name: "Kill", Tunnels: []string{"a"}, KillSwitch: true},
			{ID: "bare", Name: "Bare", Kind: ExitRouter, Router: "R"}, {ID: "shut", Name: "Shut", Kind: ExitRouter, Router: "R", KillSwitch: true, Fallback: FallbackBlock},
			{ID: "gone", Name: "Gone", Kind: ExitRouter, Router: "S", Missing: []Missing{{Kind: MissingRouter, ID: "S", Name: "S"}}}},
		Policies: []Policy{{ID: 1, Name: "P", Enabled: true, Exit: away}},
		Profiles: []Profile{{ID: 1, Name: "Home", Routers: []string{"R"}, Policies: []int{1}, Exits: map[int]string{1: there}}}}
}

// protects says how a policy keeps its traffic in at a place.
func protects(c *Config, at string) string {
	prof := c.automatic(at)
	p := c.EffectiveIn(c.Policies[0], prof)
	pl := c.PlaceOf(p, at)
	switch {
	case pl.Action == ActionDirect || pl.Action == PlaceRouterDecides || pl.Action == PlaceRouterPolicy:
		return "open"
	case pl.Action == ActionBlock || On(p.KillSwitch) || len(p.Missing) > 0:
		return "closed"
	case len(p.Tunnels) == 0:
		return "open"
	}
	return "tunnel"
}

// An older helper, and an older app that changes anything, send nothing out
// directly that an exit keeps in.
func TestOlderKeepsIn(t *testing.T) {
	ids := []string{ExitDirect, ExitBlock, "open", "kill", "bare", "shut", "gone"}
	for _, away := range ids {
		for _, there := range ids {
			c := oneExit(away, there)
			if err := c.Validate(); err != nil {
				t.Fatalf("%s, %s: %v", away, there, err)
			}
			helper := older(t, c)
			if err := helper.Validate(); err != nil {
				t.Fatalf("%s, %s: an older helper: %v", away, there, err)
			}
			app := older(t, c)
			app.Policies[0].Leak.DoHCanary = Ptr(true)
			app.KeepExits(c)
			if err := app.Validate(); err != nil {
				t.Fatalf("%s, %s: an older app: %v", away, there, err)
			}
			for _, at := range []string{"", "R"} {
				want := protects(c, at)
				for who, x := range map[string]*Config{"helper": helper, "app": app} {
					if got := protects(x, at); want == "closed" && got != "closed" || want == "tunnel" && got == "open" {
						t.Errorf("%s, %s at %q: %s with exits, %s by an older %s", away, there, at, want, got, who)
					}
				}
			}
		}
	}
}

// An older app forgets a router: the exits that lead there do not stop it, and
// what the profiles say stays.
func TestOlderForgetsRouter(t *testing.T) {
	for _, drops := range []bool{true, false} {
		was := oneExit(ExitDirect, "bare")
		was.Exits = was.Exits[:3]
		was.Routers[0].Name = ""
		was.Profiles = append(was.Profiles, Profile{ID: 2, Name: "Work", Policies: []int{1}, Exits: map[int]string{1: "kill"}},
			Profile{ID: 3, Name: "By hand", Policies: []int{1}, Exits: map[int]string{1: "shut"}})
		was.Exits = append(was.Exits, Exit{ID: "shut", Name: "Shut", Kind: ExitRouter, Router: "R", Fallback: FallbackBlock}, Exit{ID: "spare", Name: "Spare", Kind: ExitRouter, Router: "R"})
		if err := was.Validate(); err != nil {
			t.Fatal(err)
		}
		c := copied(t, was)
		if drops {
			c = older(t, was)
		}
		c.Routers, c.Policies[0].AtRouters = nil, nil
		c.Profiles[0].Routers = nil
		c.KeepExits(was)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.Exit("spare"); ok || len(was.Exits) != 5 {
			t.Errorf("an exit to the forgotten router stayed: %+v", c.Exits)
		}
		if p := c.EffectiveIn(c.Policies[0], &c.Profiles[1]); p.Action != ActionTunnel || !On(p.KillSwitch) {
			t.Errorf("in Work: %+v", p)
		}
		if p := c.EffectiveIn(c.Policies[0], &c.Profiles[2]); !On(p.KillSwitch) || len(p.Missing) != 1 {
			t.Errorf("its router was forgotten: %+v", p)
		}
	}
}

// The profile a followed router has is also the one for away.
func TestMakeExitsFollowedDefault(t *testing.T) {
	c := oneExit("", "")
	c.UseExits, c.Exits, c.Profiles[0].Exits = false, nil, nil
	c.Policies[0] = Policy{ID: 1, Name: "P", Enabled: true, Action: ActionDirect, Tunnels: []string{"a"}, AtRouters: map[string]Place{"R": {Action: ActionTunnel}}}
	c.Profiles[0].From, c.DefaultProfile = &Origin{Router: "R"}, 1
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	x := copied(t, c)
	x.UseExits = true
	if err := x.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"", "R"} {
		if want, got := answer(c, c.Policies[0], at, c.automatic(at)), answer(x, x.Policies[0], at, x.automatic(at)); got != want {
			t.Errorf("at %q: %s, with exits %s", at, want, got)
		}
	}
	if p := x.automatic("R"); p == nil || p.From == nil || x.automatic("").From != nil || x.automatic("").Beside != p.ID {
		t.Errorf("%+v", x.Profiles)
	}
}

// What a policy chose about encrypted DNS counts again when the device-wide
// setting leaves it to the policies.
func TestExitKeepsDNSChoice(t *testing.T) {
	for _, use := range []bool{false, true} {
		c := &Config{Version: 1, BlockDoT: BlockAlways, BlockDoH: BlockNever, UseExits: use, Tunnels: []Tunnel{{ID: "a", Name: "A", Type: TypeWireGuard}},
			Policies: []Policy{{ID: 1, Name: "P", Enabled: true, Tunnels: []string{"a"}, Leak: Leak{BlockDoT: Ptr(true), BlockDoH: Ptr(true)}}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		c.BlockDoT, c.BlockDoH = BlockPolicy, BlockPolicy
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if l := c.Effective(c.Policies[0]).Leak; !On(l.BlockDoT) || !On(l.BlockDoH) {
			t.Errorf("exits %v: %+v", use, l)
		}
	}
}

// An older app changes a policy: a profile that is only picked by hand keeps
// the exit that app could not see, but another policy with its number does not
// get it.
func TestOlderKeepsPicked(t *testing.T) {
	for _, own := range []bool{true, false} {
		was := oneExit(ExitDirect, "open")
		was.Profiles = append(was.Profiles, Profile{ID: 2, Name: "Work", Policies: []int{1}, Exits: map[int]string{1: "kill"}})
		if own { // Work has the policy's own exit, away another one
			was.Policies[0].Exit = "kill"
			was.Profiles[1].Exits = nil
			was.Profiles = append(was.Profiles, Profile{ID: 3, Name: "Away", Policies: []int{1}, Exits: map[int]string{1: ExitDirect}})
			was.DefaultProfile = 3
		}
		was.ProfilePick = 2
		if err := was.Validate(); err != nil {
			t.Fatal(err)
		}
		c := older(t, was)
		c.Policies[0].Leak.DoHCanary = Ptr(true)
		c.KeepExits(was)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		prof, _ := c.ProfileAt("")
		if id := c.Policies[0].ExitIn(prof); id != "kill" {
			t.Errorf("own %v: %q", own, id)
		}
		// One that goes where it went is a new one only when its identity
		// says so: else a new name and new rules would lose its kill switch.
		for _, uid := range []string{"", "new"} {
			with := copied(t, was)
			if uid != "" {
				with.Policies[0].UID = "old"
			}
			c = older(t, with)
			c.Policies[0].Name, c.Policies[0].Domains, c.Policies[0].UID = "Another", []string{"example.com"}, uid
			c.KeepExits(with)
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			prof, _ = c.ProfileAt("")
			if id := c.Policies[0].ExitIn(prof); !own && (id == "kill") != (uid == "") {
				t.Errorf("uid %q: %q", uid, id)
			}
		}
		c = older(t, was)
		c.Policies[0] = Policy{ID: 1, Name: "Another", Enabled: true, Action: ActionBlock, Domains: []string{"example.com"}}
		c.KeepExits(was)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		prof, _ = c.ProfileAt("")
		if id := c.Policies[0].ExitIn(prof); id != ExitBlock {
			t.Errorf("own %v: another policy has %q", own, id)
		}
		// Two that catch everything are not the same for that.
		with := copied(t, was)
		with.Policies[0].AllTraffic, with.Policies[0].Domains = true, nil
		c = older(t, with)
		c.Policies[0] = Policy{ID: 1, Name: "Another", Enabled: true, Action: ActionBlock, AllTraffic: true}
		c.KeepExits(with)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		prof, _ = c.ProfileAt("")
		if id := c.Policies[0].ExitIn(prof); id != ExitBlock {
			t.Errorf("own %v: another policy for all traffic has %q", own, id)
		}
	}
}

// What an older program is shown makes exits that show it the same again:
// devices that sync only the older settings do not change them in turns.
func TestOlderSettingsStay(t *testing.T) {
	check := func(c *Config) {
		t.Helper()
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		x := older(t, c)
		x.UseExits = true
		if err := x.Validate(); err != nil {
			t.Fatal(err)
		}
		for i := range c.Policies {
			if a, b := contents(c.olderSettings(c.Policies[i])), contents(x.olderSettings(x.Policies[i])); a != b {
				t.Fatalf("%s\nthen\n%s", a, b)
			}
		}
	}
	r := rand.New(rand.NewSource(5))
	for range 1000 {
		c, _ := randomConfig(t, r)
		c.UseExits = true
		check(c)
	}
	ids := []string{ExitDirect, ExitBlock, "open", "kill", "bare", "shut", "gone"}
	for _, away := range ids {
		for _, there := range ids {
			check(oneExit(away, there))
		}
	}
}
