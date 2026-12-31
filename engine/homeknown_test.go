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
