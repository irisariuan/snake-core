package engine

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// While nobody knows where the device is, it has not left, and what blocks on a
// network blocks.
func TestHomeKnown(t *testing.T) {
	c := config.Default()
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"@rules 2", "var left = false", `on leave("Home") -> set($left, true)`, "a.example and $left -> drop", `b.example and network("Home") -> drop`}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(nil)
	e.Set(decide.New(c, nil), nil)
	is := func(name string, want string) {
		t.Helper()
		f := decide.Flow{Names: []string{name}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443}
		if v := e.planNow(f, false).v; v.Action != want {
			t.Errorf("%s: %s, want %s", name, v.Action, want)
		}
	}
	e.HomeKnown("k", nil)
	is("b.example", "block")
	e.SetHome("", nil)
	e.AwaitHome()
	is("b.example", "block")
	is("a.example", "direct")
	e.HomeKnown("k", nil)
	is("a.example", "direct")
	e.HomeKnown("", nil)
	is("a.example", "block")
	is("b.example", "direct")
}

// A connection that waited for the look at the network is decided with what the
// rules set because of it.
func TestHomeKnownAtOnce(t *testing.T) {
	c := config.Default()
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"t"}, Domains: []string{"@rules 2", "var home = false",
		`on join("Home") -> set($home, true)`, `on leave("Home") -> set($home, false)`, "a.example and $home -> drop"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(nil)
	e.Set(decide.New(c, nil), nil)
	f := decide.Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443}
	for range 300 {
		e.HomeKnown("", nil)
		done := make(chan bool)
		for range 4 {
			go func() {
				for e.At() == "" {
				}
				done <- e.planNow(f, false).v.Action == config.ActionBlock
			}()
		}
		e.HomeKnown("k", nil)
		for range 4 {
			if !<-done {
				t.Fatal("a connection went out before the rules knew of the network")
			}
		}
	}
}

// A policy that a change of the network turns on counts as on until it is, and its
// connections wait for its tunnel instead of going out.
func TestHomeTurns(t *testing.T) {
	c := config.Default()
	c.Routers = []config.Router{{Key: "k", Name: "Home"}}
	c.Tunnels = []config.Tunnel{{ID: "t", Type: config.TypeWireGuard, Enabled: true}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: []string{"@rules 2.1", `on leave("Home") -> turn_on("VPN")`, `on join("Home") -> turn_off("VPN")`}},
		{ID: 2, Name: "VPN", Tunnels: []string{"t"}, Domains: []string{"@rules 2.1", "a.example"}, KillSwitch: config.Ptr(false)}}
	e := New(nil)
	set := func(on bool) {
		n := *c
		n.Policies = append([]config.Policy{}, c.Policies...)
		n.Policies[1].Enabled = on
		e.Set(decide.New(&n, nil), nil)
	}
	out := func() bool {
		r := e.planNow(decide.Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443}, false)
		return !r.v.Matched
	}
	set(false)
	if turns, _ := e.HomeKnown("k", nil); len(turns) != 1 || turns[0].On || !out() {
		t.Error("at home", turns)
	}
	e.LookingHome()
	if r := e.planNow(decide.Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443}, false); r.v.Policy != 2 || !r.waits() {
		t.Errorf("it goes out while nobody knows: %+v", r)
	}
	turns, _ := e.HomeKnown("", nil)
	if _, known := e.Placed(); known || len(turns) != 1 || !turns[0].On || out() {
		t.Error("it goes out before the policy is on", turns)
	}
	if turns, _ := e.HomeKnown("", nil); len(turns) != 0 || out() {
		t.Error("another look", turns)
	}
	set(true)
	e.Turned()
	if _, known := e.Placed(); !known || out() {
		t.Error("it is on")
	}
	set(false) // the person's own
	if !out() {
		t.Error("it is off")
	}

	// It leaves again before a policy is off, and then that is saved first.
	e.HomeKnown("k", nil)
	e.HomeKnown("", nil)
	set(false)
	if out() {
		t.Error("it goes out between the two")
	}
	set(true)
	e.Turned()

	// The network changes again before the policy is on: that it is then says nothing of the
	// new network.
	e.HomeKnown("k", nil)
	e.HomeKnown("", nil)
	e.LookingHome()
	set(true)
	e.Turned()
	if _, known := e.Placed(); known {
		t.Error("a saved switch ends the search for the network")
	}
	set(false)

	// A start on the network where the device was changes nothing, on another it does.
	for last, want := range map[string]int{"k": 0, "": 1} {
		e := New(nil)
		e.Set(decide.New(c, nil), nil)
		e.SetLast(last)
		if turns, _ := e.HomeKnown("k", nil); len(turns) != want {
			t.Errorf("from %q: %v", last, turns)
		}
	}
}

// At a router the way through one of its policies is only made once the policy is on.
func TestHomeTurnsAtRouter(t *testing.T) {
	c := config.Default()
	c.Mode = config.ModeConnected
	c.Routers = []config.Router{{Key: "k", Name: "Home"}, {Key: "o", Name: "Office"}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: []string{"@rules 2.1", `on leave("Home") -> turn_on("VPN")`}},
		{ID: 2, Name: "VPN", RouterPolicy: "RP", AtRouters: map[string]config.Place{"o": {Action: config.PlaceRouterPolicy, RouterPolicy: "RP"}}, Domains: []string{"@rules 2.1", "a.example"}, KillSwitch: config.Ptr(false)}}
	e := New(nil)
	e.Set(decide.New(c, nil), nil)
	e.HomeKnown("k", nil)
	turns, _ := e.HomeKnown("o", nil)
	r := e.planNow(decide.Flow{Names: []string{"a.example"}, Dst: netip.MustParseAddr("203.0.113.1"), Network: "tcp", Port: 443}, false)
	if len(turns) != 1 || r.v.Policy != 2 || r.via != "block" {
		t.Errorf("%v %+v", turns, r)
	}
}
