package engine

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// A redirect: rule counts at once: what is open to where it does not lead ends,
// all else goes on.
func TestRedirectEndsOpen(t *testing.T) {
	r := redirectRig(t, nil)
	r.w.hold = func(string, string, netip.AddrPort) net.Conn {
		a, b := net.Pipe()
		go io.Copy(b, b)
		return a
	}
	set := func(rules ...string) {
		t.Helper()
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: append(rules, "drop:plain.example")}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		r.e.Set(decide.New(c, nil), nil)
	}
	open := func(network, name string) net.Conn {
		t.Helper()
		to := netip.AddrPortFrom(netip.MustParseAddr(r.lookup(t, name)[0]), 8443)
		var c net.Conn
		var err error
		if network == "udp" {
			c, err = r.tnet.DialUDPAddrPort(netip.AddrPort{}, to)
		} else {
			c, err = r.tnet.DialTCPAddrPort(to)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	goesOn := func(c net.Conn) bool {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(c, "ping")
		n, _ := c.Read(make([]byte, 4))
		return n == 4
	}
	// ends: a TCP connection is seen to end, without waiting for a deadline.
	ends := func(c net.Conn) bool {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Read(make([]byte, 4))
		return err != nil && !timedOut(err)
	}
	settled := func(n int) bool {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			r.e.open.mu.Lock()
			have := len(r.e.open.m)
			r.e.open.mu.Unlock()
			if have == n {
				return true
			}
		}
		return false
	}
	r.w.dns["other.example"] = []string{"198.51.100.2"}
	set()
	old, other, flow := open("tcp", "old.example"), open("tcp", "other.example"), open("udp", "old.example")
	if !goesOn(old) || !goesOn(other) || !goesOn(flow) || !settled(3) {
		t.Fatal("not open")
	}
	set("redirect:nobody.example;to:new.example")
	set("other.example") // another way, but not elsewhere
	time.Sleep(20 * time.Millisecond)
	if !goesOn(old) || !goesOn(other) || !goesOn(flow) {
		t.Fatal("a rule about another site ended them")
	}
	r.e.SetPause(Pause{On: true})
	set("redirect:old.example;to:new.example")
	time.Sleep(20 * time.Millisecond)
	if !goesOn(old) {
		t.Fatal("ended while paused")
	}
	r.e.SetPause(Pause{})
	if !ends(old) || !settled(1) || !goesOn(other) {
		t.Fatal("still at the old site, or the other one ended")
	}
	led := open("tcp", "old.example")
	if !goesOn(led) {
		t.Fatal("not led")
	}
	set("redirect:old.example;to:192.0.2.9")
	if !ends(led) {
		t.Error("the rule leads elsewhere, and it goes on")
	}
	led = open("tcp", "old.example")
	if !goesOn(led) {
		t.Fatal("not led")
	}
	set()
	if !ends(led) || !goesOn(other) {
		t.Error("the rule is gone, and it goes on")
	}
	set("redirect:old.example;to:new.example")
	r.e.SetPause(Pause{On: true, Until: time.Now().Add(300 * time.Millisecond)})
	if old = open("tcp", "old.example"); !ends(old) || !goesOn(other) {
		t.Error("the pause is over, and it goes on")
	}
}

// The rule comes, or a pause from it ends, while the connection is being opened.
func TestRedirectWhileDialing(t *testing.T) {
	for _, paused := range []bool{false, true} {
		r := redirectRig(t, nil)
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "moved", Enabled: true, Action: config.ActionDirect, Domains: []string{"redirect:198.51.100.1;to:192.0.2.80"}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		change := func() { r.e.Set(decide.New(c, nil), nil) }
		if paused {
			r.e.SetPause(Pause{On: true})
			change()
			change = func() { r.e.SetPause(Pause{}) }
		}
		r.w.hold = func(_, _ string, dst netip.AddrPort) net.Conn {
			if dst.Addr() == netip.MustParseAddr("198.51.100.1") {
				change()
				time.Sleep(20 * time.Millisecond) // it has looked
			}
			a, b := net.Pipe()
			go io.Copy(b, b)
			return a
		}
		in, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort("198.51.100.1:8443"))
		if err != nil {
			t.Fatal(err)
		}
		in.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := in.Read(make([]byte, 1)); err == nil || timedOut(err) {
			t.Errorf("paused %v: goes on: %v", paused, err)
		}
		in.Close()
	}
}
