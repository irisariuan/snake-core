package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/tag"
)

// slowTunnel is a direct path that connects after a delay, or not at all.
type slowTunnel struct {
	fakeTunnel
	delay atomic.Int64
	fail  atomic.Bool
	up    atomic.Bool
}

func (t *slowTunnel) Has(dst netip.Addr) bool { return t.up.Load() && dst.Unmap().Is4() }
func (t *slowTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-time.After(time.Duration(t.delay.Load())):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if t.fail.Load() {
		return nil, errors.New("no session")
	}
	return t.w.serve("straight", network, netip.MustParseAddrPort(address)), nil
}

// slowWorld delays the router's way.
type slowWorld struct {
	markWorld
	delay atomic.Int64
}

func (w *slowWorld) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	time.Sleep(time.Duration(w.delay.Load()))
	return w.markWorld.DialDirect(ctx, network, dst)
}

// At home, a router policy with a direct path: each TCP connection takes
// whichever way connects first, UDP takes the way that has been faster,
// and a direct path that is down or failing changes nothing.
func TestRaceDirect(t *testing.T) {
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "far", Enabled: true, Tunnels: []string{"tokyo"}, CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true),
			AtRouters: map[string]config.Place{"home": {Action: config.PlaceRouterPolicy, RouterPolicy: "Tokyo apps"}}},
	}, func(c *config.Config) {
		c.Mode = config.ModeConnected
		c.Routers = []config.Router{{Key: "home", Name: "Home"}}
	})
	sw := &slowWorld{markWorld: markWorld{r.w}}
	r.e.plat = sw
	direct := &slowTunnel{fakeTunnel: fakeTunnel{w: r.w, id: "straight"}}
	r.e.SetHome("home", map[string]RouterRoute{
		"Tokyo apps": {Name: "Tokyo apps", Direct: direct, Mark: func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: 27}, nil }},
	})
	want := func(say string, straight bool) {
		t.Helper()
		since := newest(r.e)
		got, err := r.get(t, "203.0.113.1:443")
		if err != nil || got != say+":203.0.113.1:443" {
			t.Fatalf("got %q %v, want %s", got, err, say)
		}
		if rec := last(t, r.e, since, "203.0.113.1:443"); rec.Straight != straight || rec.Via != "router:Tokyo apps" {
			t.Errorf("record: %+v", rec)
		}
	}
	// Not connected: the router's way only.
	want("dscp27", false)

	// Direct faster.
	set := func(router, straight time.Duration) {
		sw.delay.Store(int64(router))
		direct.delay.Store(int64(straight))
	}
	direct.up.Store(true)
	set(150*time.Millisecond, 0)
	want("straight", true)
	// Router faster.
	set(0, 150*time.Millisecond)
	want("dscp27", false)
	// Direct failing: the router's way, even though slower.
	set(100*time.Millisecond, 0)
	direct.fail.Store(true)
	want("dscp27", false)

	st := r.e.RaceStats()["Tokyo apps"]
	if st.RouterWins != 2 || st.DirectWins != 1 {
		t.Errorf("stats %+v", st)
	}
}

func TestPreferDirect(t *testing.T) {
	var s raceStats
	if s.preferDirect("x") {
		t.Fatal("prefers with nothing measured")
	}
	s.note("x", false, 50*time.Millisecond)
	if s.preferDirect("x") {
		t.Fatal("prefers with the direct way not measured")
	}
	s.note("x", true, 20*time.Millisecond)
	if !s.preferDirect("x") {
		t.Fatal("does not prefer the faster direct way")
	}
	for i := 0; i < 6; i++ {
		s.slower("x", true, 200*time.Millisecond)
	}
	if s.preferDirect("x") {
		t.Fatal("still prefers a direct way that keeps losing")
	}
}
