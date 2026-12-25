package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// rawQuery is a DNS query for name (A).
func rawQuery(id byte, name string) []byte {
	q := []byte{7, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// A lookup whose first datagram is lost is asked again, and only an answer to
// its own question counts.
func TestExchangeAsksAgain(t *testing.T) {
	q := rawQuery(1, "a.example")
	reply := func(q []byte, last byte) []byte {
		a := append([]byte(nil), q...)
		a[2] |= 0x80
		return append(a, last)
	}
	a, b := net.Pipe()
	defer b.Close()
	asked := make(chan int, 1)
	go func() {
		buf := make([]byte, 512)
		for n := 1; ; n++ {
			if _, err := b.Read(buf); err != nil {
				return
			}
			if n == 1 {
				continue // lost
			}
			b.Write(q)                                    // its own question
			b.Write(reply(rawQuery(1, "b.example"), 1))   // the id of this one by chance
			b.Write(reply(rawQuery(2, "a.example"), 2))   // another id
			b.Write(reply(rawQuery(1, "A.example"), 'x')) // some resolvers change the case
			asked <- n
			return
		}
	}()
	began := time.Now()
	got := New(nil).exchange(context.Background(), func() bool { return true }, "udp", q, func(context.Context) (net.Conn, error) { return a, nil })
	if len(got) != len(q)+1 || got[len(got)-1] != 'x' {
		t.Fatalf("answer %q", got)
	}
	if n, d := <-asked, time.Since(began); n != 2 || d > 2*time.Second {
		t.Errorf("asked %d times, %v", n, d)
	}
	if answers(rawQuery(1, "\xe4.example"), reply(rawQuery(1, "\xf6.example"), 0)) {
		t.Error("another name")
	}
	refused := []byte{7, 1, 0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0} // FORMERR without the question
	if !answers(q, refused) || answers(q, refused[:11]) || answers(q[:14], reply(q, 0)) {
		t.Error("short messages")
	}
}

// A question is not asked again by its way once something changed that it was
// chosen by: a kill switch may be on by now.
func TestExchangeStopsAskingAfterAChange(t *testing.T) {
	for name, change := range map[string]func(*Engine){
		"rules":        func(e *Engine) { e.Set(decide.New(config.Default(), nil), nil) },
		"pause":        func(e *Engine) { e.SetPause(Pause{}) },
		"end of pause": func(*Engine) { time.Sleep(200 * time.Millisecond) },
		"network":      func(e *Engine) { e.AwaitHome() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			defer b.Close()
			e := New(nil)
			p := Pause{On: true}
			if name == "end of pause" {
				p.Until = time.Now().Add(100 * time.Millisecond)
			}
			e.SetPause(p)
			still := e.unchanged()
			asked := make(chan struct{}, 9)
			go func() {
				for {
					if _, err := b.Read(make([]byte, 512)); err != nil {
						return
					}
					asked <- struct{}{}
					change(e)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			e.exchange(ctx, still, "udp", rawQuery(1, "a.example"), func(context.Context) (net.Conn, error) { return a, nil })
			if n := len(asked); n != 1 {
				t.Errorf("asked %d times", n)
			}
		})
	}
}

// A lookup that waited for the look at the network is asked again like any
// other: what it waited for is no change after it chose its way.
func TestWaitedLookupAsksAgain(t *testing.T) {
	r := newRig(t, nil)
	r.e.AwaitHome()
	time.AfterFunc(50*time.Millisecond, func() { r.e.SetHome("", nil) })
	way, _ := r.e.planLookup(context.Background(), config.App{}, netip.MustParseAddrPort("192.168.1.1:53"), "plain.example")
	if !way.still() {
		t.Error("it counts as changed")
	}
	r.e.SetPause(Pause{On: true})
	if way.still() {
		t.Error("a pause does not count")
	}
}

type turningTunnel struct {
	*fakeTunnel
	turn func()
}

func (t turningTunnel) DialContext(context.Context, string, string) (net.Conn, error) {
	t.turn()
	return nil, errors.New("no answer")
}

// A lookup whose tunnel does not answer goes out directly only where the
// rules of then still allow it.
func TestLookupDirectlyByTheRulesOfThen(t *testing.T) {
	on := func(id int, tun string, kill bool, sites ...string) config.Policy {
		return config.Policy{ID: id, Name: tun, Enabled: true, Tunnels: []string{tun}, Domains: sites, KillSwitch: config.Ptr(kill)}
	}
	all := func(c *config.Config) { c.OtherDNS = "tokyo" }
	for name, tc := range map[string]struct {
		before, after []config.Policy
		set           func(*config.Config)
		then          func(*Engine)
		direct        bool
	}{
		"nothing changes":    {before: []config.Policy{on(1, "tokyo", false, "video.example")}, direct: true},
		"kill switch":        {before: []config.Policy{on(1, "tokyo", false, "video.example")}, after: []config.Policy{on(1, "tokyo", true, "video.example")}},
		"no policy any more": {before: []config.Policy{on(1, "tokyo", false, "video.example")}, after: []config.Policy{on(1, "tokyo", true, "other.example")}, direct: true},
		"now blocked": {before: []config.Policy{on(1, "tokyo", false, "video.example")},
			after: []config.Policy{{ID: 1, Name: "b", Enabled: true, Action: config.ActionBlock, Domains: []string{"video.example"}}}, direct: true},
		"other lookups, kill switch": {after: []config.Policy{on(1, "tokyo", true, "video.example")}, set: all},
		"other lookups, on its way": {set: all, then: func(e *Engine) {
			e.SetWaiting(map[string]time.Time{"tokyo": {}})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.e.HoldTimeout = 100 * time.Millisecond
			tun := map[string]Tunnel{}
			use := func(pols []config.Policy) {
				c := config.Default()
				c.Policies = pols
				if tc.set != nil {
					tc.set(c)
				}
				r.e.Set(decide.New(c, nil), tun)
			}
			turned := false
			tun["tokyo"] = turningTunnel{&fakeTunnel{w: r.w, id: "tokyo"}, func() {
				if turned {
					return
				}
				turned = true
				if tc.after != nil {
					use(tc.after)
				}
				if tc.then != nil {
					tc.then(r.e)
				}
			}}
			use(tc.before)
			got := r.e.resolve(config.App{}, netip.MustParseAddrPort("192.0.2.53:53"), "udp", rawQuery(1, "video.example"))
			if (got != nil) != tc.direct || !turned {
				t.Errorf("answer %q, the tunnel was asked: %v", got, turned)
			}
		})
	}
}

// While a lookup waits for the tunnel of its alias, a policy takes the name
// itself: that one is followed, also where the alias's policy is still there.
func TestLookupTakenWhileItsAliasWaits(t *testing.T) {
	for _, stays := range []bool{true, false} {
		r := newRig(t, nil)
		r.e.HoldTimeout = 3 * time.Second
		tokyo := &fakeTunnel{w: r.w, id: "tokyo", dns: []netip.Addr{netip.MustParseAddr("10.0.0.53")}}
		alias := config.Policy{ID: 1, Name: "v", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"**.cdn.example"}}
		name := config.Policy{ID: 2, Name: "n", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, KillSwitch: config.Ptr(true)}
		use := func(tuns map[string]Tunnel, pols ...config.Policy) {
			c := config.Default()
			c.Policies = pols
			r.e.Set(decide.New(c, nil), tuns)
		}
		r.e.names.learnAlias(answer{chain: []string{"video.example", "edge.cdn.example"}})
		use(nil, alias)
		r.e.SetWaiting(map[string]time.Time{"tokyo": {}})
		time.AfterFunc(50*time.Millisecond, func() {
			tuns := map[string]Tunnel{"tokyo": tokyo}
			if stays {
				use(tuns, alias, name)
			} else {
				use(tuns, name)
			}
			r.e.SetWaiting(nil)
		})
		way, _ := r.e.planLookup(context.Background(), config.App{}, netip.MustParseAddrPort("192.168.1.1:53"), "video.example")
		if way.v.Policy != 2 || way.via == "direct" {
			t.Errorf("stays %v: it goes %q, policy %d", stays, way.via, way.v.Policy)
		}
	}
}
