package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
)

// cutRig is a device with open connections.
type cutRig struct {
	*rig
	t *testing.T
}

func newCutRig(t *testing.T) *cutRig {
	r := &cutRig{redirectRig(t, nil), t}
	r.w.hold = func(string, string, netip.AddrPort) net.Conn {
		a, b := net.Pipe()
		go io.Copy(b, b)
		return a
	}
	r.w.dns["games.example"] = []string{"198.51.100.10"}
	r.w.dns["other.example"] = []string{"198.51.100.11"}
	r.w.dns["bank.example"] = []string{"198.51.100.12"}
	return r
}

func (r *cutRig) set(rules string) {
	r.t.Helper()
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: strings.Split(rules, "\n")}}
	if err := c.Validate(); err != nil {
		r.t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
}

func (r *cutRig) open(network, name string) net.Conn {
	r.t.Helper()
	to := netip.AddrPortFrom(netip.MustParseAddr(r.lookup(r.t, name)[0]), 8443)
	var c net.Conn
	var err error
	if network == "udp" {
		c, err = r.tnet.DialUDPAddrPort(netip.AddrPort{}, to)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err = r.tnet.DialContextTCPAddrPort(ctx, to)
	}
	if err != nil {
		r.t.Fatal(name, err)
	}
	r.t.Cleanup(func() { c.Close() })
	if !r.goesOn(c) {
		r.t.Fatalf("%s %s is not open", network, name)
	}
	return c
}

func (r *cutRig) goesOn(c net.Conn) bool {
	c.SetDeadline(time.Now().Add(time.Second))
	io.WriteString(c, "ping")
	n, _ := c.Read(make([]byte, 4))
	return n == 4
}

// wasReset waits for the end of a connection that is silent.
func (r *cutRig) wasReset(c net.Conn) bool {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 4))
	if err != nil && !timedOut(err) && !errors.Is(err, io.EOF) && (errors.Is(err, syscall.ECONNRESET) || strings.Contains(err.Error(), "reset")) {
		return true
	}
	r.t.Logf("ended with %v", err)
	return false
}

// What is blocked when the settings are saved ends at once, with a reset, and all
// else goes on.
func TestDropCutsOpen(t *testing.T) {
	r := newCutRig(t)
	r.set("nobody.example")
	tcp, udp, other := r.open("tcp", "games.example"), r.open("udp", "games.example"), r.open("tcp", "other.example")
	r.set("@rules 2.2\nnobody.example -> drop")
	time.Sleep(20 * time.Millisecond)
	if !r.goesOn(tcp) || !r.goesOn(udp) {
		t.Fatal("a rule about another site cut them")
	}
	r.set("@rules 2.2\ngames.example -> drop")
	if !r.wasReset(tcp) {
		t.Error("not reset")
	}
	since := newest(r.e)
	if r.goesOn(udp) || r.goesOn(udp) {
		t.Error("the datagrams go on")
	}
	if rec := last(t, r.e, since, "198.51.100.10:8443"); rec.Via != "block" || rec.Verdict.PolicyName != "p" || rec.Name != "games.example" || newest(r.e) != since+1 {
		t.Errorf("record: %+v", rec)
	}
	if !r.goesOn(other) {
		t.Error("another site was cut")
	}
	r.set("nobody.example")
	if !r.goesOn(udp) {
		t.Error("the rule is gone, and the datagrams are still refused")
	}
	// By its address, too, and after a pause in which no rule counted.
	r.e.SetPause(Pause{On: true})
	r.set("@rules 2.2\n198.51.100.11/32 -> drop")
	time.Sleep(20 * time.Millisecond)
	if !r.goesOn(other) {
		t.Error("cut while paused")
	}
	r.e.SetPause(Pause{})
	if !r.wasReset(other) {
		t.Error("the pause is over, and it goes on")
	}
}

// Rules before version 2.2, and drop(cut: false), are for new connections only.
func TestDropLeavesOpen(t *testing.T) {
	for _, rule := range []string{"drop:games.example", "@rules 2.1\ngames.example -> drop", "@rules 2.2\ngames.example -> drop(cut: false)"} {
		r := newCutRig(t)
		r.set("nobody.example")
		tcp, udp := r.open("tcp", "games.example"), r.open("udp", "games.example")
		r.set(rule)
		r.e.Moved()
		time.Sleep(50 * time.Millisecond)
		if !r.goesOn(tcp) || !r.goesOn(udp) {
			t.Errorf("%s: cut", rule)
		}
	}
}

// The same rules can block by now: another connection set a variable.
func TestDropCutsLater(t *testing.T) {
	r := newCutRig(t)
	r.set("@rules 2.2\nvar work = false\nbank.example -> set($work, true)\ngames.example and $work -> drop")
	games, other := r.open("tcp", "games.example"), r.open("tcp", "other.example")
	time.Sleep(50 * time.Millisecond)
	if !r.goesOn(games) {
		t.Fatal("cut before")
	}
	r.open("tcp", "bank.example")
	if !r.wasReset(games) || !r.goesOn(other) {
		t.Error("the variable has another value, and it goes on, or the other one was cut")
	}
}

// By the time of day: what the clock of the daemon calls.
func TestDropCutsByTime(t *testing.T) {
	r := newCutRig(t)
	// A time zone in which it is noon, and then one in which it is midnight.
	zone := func(hour int) *time.Location {
		now := time.Now().UTC()
		return time.FixedZone("", ((hour-now.Hour()+36)%24-12)*3600-now.Minute()*60)
	}
	r.e.SetZone(zone(12))
	r.set("@rules 2.2\ngames.example and time in 23:30..00:30 -> drop")
	games := r.open("tcp", "games.example")
	r.e.Moved()
	time.Sleep(20 * time.Millisecond)
	if !r.goesOn(games) {
		t.Fatal("cut at noon")
	}
	r.e.SetZone(zone(0))
	r.e.Moved()
	if !r.wasReset(games) {
		t.Error("it is midnight, and it goes on")
	}
}

// A rule that asks for the network blocks while it is not known. That cuts
// nothing until it is.
func TestDropWaitsForNetwork(t *testing.T) {
	r := newCutRig(t)
	c := config.Default()
	c.Routers = []config.Router{{Key: "h", Name: "Home"}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: []string{"@rules 2.2", `games.example and network("Home") -> drop`}}}
	r.e.HomeKnown("", nil)
	r.e.Set(decide.New(c, nil), nil)
	games := r.open("tcp", "games.example")
	r.e.LookingHome()
	r.e.Moved()
	time.Sleep(20 * time.Millisecond)
	if !r.goesOn(games) {
		t.Fatal("cut while the network is not known")
	}
	r.e.HomeKnown("h", nil)
	if !r.wasReset(games) {
		t.Error("it is home, and it goes on")
	}
}

// What a route with for: holds goes on, though a new connection would be blocked.
func TestHeldRouteIsNotCut(t *testing.T) {
	r := newCutRig(t)
	rules := "@rules 2.2\nvar work = false\nbank.example -> set($work, true)\ngames.example and not $work -> route(for: idle 1h), prioritize(1)\ngames.example and $work -> drop"
	r.set(rules)
	games := r.open("tcp", "games.example")
	r.open("tcp", "bank.example")
	time.Sleep(3 * cutGap / 2)
	if !r.goesOn(games) {
		t.Error("cut, though the route holds")
	}
}

// Cut ends what it names, once.
func TestCut(t *testing.T) {
	r := newCutRig(t)
	r.set("bank.example")
	games, udp, other := r.open("tcp", "games.example"), r.open("udp", "games.example"), r.open("tcp", "other.example")
	fits := func(names []string, a netip.Addr) bool {
		if !a.IsValid() {
			t.Error("no address")
		}
		return slices.Contains(names, "games.example")
	}
	if n := r.e.Cut(Cut{Policy: 2, Everyone: true, Fits: fits}); n != 0 {
		t.Errorf("no such policy: %d", n)
	}
	if n := r.e.Cut(Cut{Policy: 1, Device: "tv", Fits: fits}); n != 0 {
		t.Errorf("another device: %d", n)
	}
	if n := r.e.Cut(Cut{Policy: 1, By: []string{"games.example"}, Fits: fits}); n != 0 {
		t.Errorf("opened with the one that started the rule: %d", n)
	}
	if n := r.e.Cut(Cut{Policy: 1, By: []string{"bank.example"}, Fits: fits}); n != 2 {
		t.Errorf("%d ended, not 2", n)
	}
	if !r.wasReset(games) || !r.goesOn(other) {
		t.Error("not reset, or the other one was")
	}
	r.set("bank.example") // as it was: that is no reason to go on
	if r.goesOn(udp) {
		t.Error("the datagrams go on where they were")
	}
	r.open("tcp", "games.example") // nothing is blocked
	r.open("udp", "games.example")
}

// Connections that Snake opens itself for an app end too.
func TestDropCutsOwn(t *testing.T) {
	r := newCutRig(t)
	r.set("nobody.example")
	r.lookup(t, "games.example") // who to ask is known from it
	c, _, err := r.e.Dial(t.Context(), config.App{}, "games.example", 8443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !r.goesOn(c) {
		t.Fatal("not open")
	}
	r.set("@rules 2.2\ngames.example -> drop")
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || timedOut(err) {
		t.Error("it goes on:", err)
	}
}

// A call goes the way of its own policy, but what another one blocks is cut.
func TestDropCutsCalls(t *testing.T) {
	r := newCutRig(t)
	set := func(rule string) {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "Video", Enabled: true, Action: config.ActionDirect, Domains: []string{"video.example"}},
			{ID: 2, Name: "Block", Enabled: true, Action: config.ActionDirect, Domains: strings.Split(rule, "\n")}}
		r.e.Set(decide.New(c, nil), nil)
	}
	o := &openFlow{f: decide.Flow{Dst: netip.MustParseAddr("203.0.114.5"), Network: "udp", Port: 50000, As: 1}}
	set("@rules 2.2\n203.0.115.0/24 -> drop")
	if _, blocked := r.e.blocksOpen(o); blocked {
		t.Error("another address is blocked")
	}
	set("@rules 2.2\n203.0.114.0/24 -> drop")
	if by, blocked := r.e.blocksOpen(o); !blocked || by.Policy != 2 {
		t.Errorf("it goes on: %+v", by)
	}
}

// What a function of an extension would say is not known where it was not asked: that
// cuts nothing, though the rule blocks where it gives no answer.
func TestDropAsksNoFunction(t *testing.T) {
	const code = "// @function over(minutes: number): boolean\nfunction over() { return false }"
	r := newCutRig(t)
	h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer h.Close()
	h.Set([]extension.Source{{Name: "Kids", Code: code, Allowed: true}})
	r.e.SetExtensions(h.Connection)
	r.e.SetFunctions(h.Call)
	c := config.Default()
	c.Extensions = []config.Extension{{Name: "Kids", Code: code}}
	c.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionDirect, Domains: strings.Split(`@rules 2.2
use over from extension "Kids"
var work = false
bank.example -> set($work, true)
games.example and $work and over(60, on_fail: drop) -> drop`, "\n")}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(c, nil), nil)
	games := r.open("tcp", "games.example")
	r.open("tcp", "bank.example")
	time.Sleep(3 * cutGap / 2)
	if !r.goesOn(games) {
		t.Error("cut")
	}
	r.open("tcp", "games.example") // it says no
}

// What is led into another site ends when that one is blocked.
func TestDropCutsInto(t *testing.T) {
	r := newCutRig(t)
	f := decide.Flow{Names: []string{"games.example"}, Dst: netip.MustParseAddr("198.51.100.10"), Network: "tcp", Port: 443, Into: "other.example"}
	o := &openFlow{f: f, into: r.e.intoOf(f, nil, netip.Addr{}), cut: func(decide.Verdict) {}}
	for rule, want := range map[string]bool{"@rules 2.2\nbank.example -> drop": false, "@rules 2.2\nother.example -> drop": true, "@rules 2.2\ngames.example -> drop": true} {
		r.set(rule)
		if _, blocked := r.e.blocksOpen(o); blocked != want {
			t.Errorf("%s: %v", rule, blocked)
		}
	}
	defer r.e.ledOpen(func() bool { return true }, o)()
	if n := r.e.Cut(Cut{Policy: 1, Fits: func(names []string, _ netip.Addr) bool { return slices.Contains(names, "other.example") }}); n != 1 {
		t.Errorf("%d ended", n)
	}
}

// The action cut of a rule: what started it goes on, and what opens after it too.
func TestRuleCuts(t *testing.T) {
	r := newCutRig(t)
	r.set("@rules 2.2\nbank.example -> cut(games.example)\non lookup(shop.example) -> cut(games.example)")
	r.w.dns["shop.example"] = []string{"198.51.100.13"}
	other, games, udp := r.open("tcp", "other.example"), r.open("tcp", "games.example"), r.open("udp", "games.example")
	time.Sleep(20 * time.Millisecond)
	if !r.goesOn(games) {
		t.Fatal("cut before")
	}
	bank := r.open("tcp", "bank.example")
	if !r.wasReset(games) || r.goesOn(udp) || !r.goesOn(other) || !r.goesOn(bank) {
		t.Error("the wrong ones ended")
	}
	again := r.open("tcp", "games.example")
	r.lookup(t, "shop.example")
	if !r.wasReset(again) {
		t.Error("a lookup ends nothing")
	}
}

// By an address: those that one program opens together all stay.
func TestRuleCutsTogether(t *testing.T) {
	r := newCutRig(t)
	r.set("@rules 2.2\n198.51.100.0/24 -> cut")
	dst := netip.MustParseAddr("198.51.100.77")
	ended := 0
	flow := func(ago time.Duration) {
		o := &openFlow{f: decide.Flow{Dst: dst}, cut: func(decide.Verdict) { ended++ }}
		t.Cleanup(r.e.ledOpen(func() bool { return true }, o))
		o.at = time.Now().Add(-ago)
	}
	flow(time.Second)
	flow(time.Minute)
	if n := r.e.Cut(Cut{Policy: 1, Addr: dst, Fits: func([]string, netip.Addr) bool { return true }}); n != 1 || ended != 1 {
		t.Errorf("%d ended, not the old one alone", n)
	}
}

// What Snake connects or looks up itself, for a connection that is open, starts nothing.
func TestOwnConnectionsCutNothing(t *testing.T) {
	r := newCutRig(t)
	r.set("@rules 2.2\nbank.example|games.example -> cut(**)\non lookup(other.example) -> cut(**)")
	r.e.real = resolver
	bank := r.open("tcp", "bank.example")
	dst := netip.MustParseAddrPort("198.51.100.12:8443")
	for _, name := range []string{"bank.example", "games.example", "other.example"} {
		c, _, err := r.e.dialTo(t.Context(), config.App{}, name, 8443, func(netip.Addr) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	r.w.dns["shop.example"] = []string{"198.51.100.13"}
	r.set("@rules 2.2\n** -> cut(**)\non lookup(**) -> cut(**)")
	if own, err := r.e.DialOwn(t.Context(), netip.MustParseAddrPort("8.8.8.8:53"), "shop.example", 8443); err != nil {
		t.Fatal(err)
	} else {
		defer own.Close()
	}
	c, _, err := r.e.dialAs(t.Context(), config.App{}, []string{"bank.example"}, false, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(30 * time.Millisecond)
	if !r.goesOn(bank) {
		t.Error("the connection of the app ended")
	}
	r.open("tcp", "games.example")
	if !r.wasReset(bank) {
		t.Error("an app connects, and nothing ends")
	}
}

// In a pause no rule of the clock or the network ends anything.
func TestPauseCutsNothing(t *testing.T) {
	r := newCutRig(t)
	r.set("@rules 2.2\non time(22:00) -> cut(**)")
	games := r.open("tcp", "games.example")
	now := time.Now().UTC()
	// A time zone in which it is 22:00 now.
	r.e.SetZone(time.FixedZone("", ((22-now.Hour()+36)%24-12)*3600-now.Minute()*60))
	r.e.SetPause(Pause{On: true})
	r.e.Clock(r.e.Now().Add(-time.Minute), r.e.Now())
	time.Sleep(30 * time.Millisecond)
	if !r.goesOn(games) {
		t.Fatal("it ended in a pause")
	}
	r.e.SetPause(Pause{})
	r.e.Clock(r.e.Now().Add(-time.Minute), r.e.Now())
	if !r.wasReset(games) {
		t.Error("it is 22:00, and it goes on")
	}
}
