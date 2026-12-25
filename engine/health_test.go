package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func TestHealthOrder(t *testing.T) {
	both := []string{"tokyo", "nyc"}
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "any", Enabled: true, Tunnels: both, CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 2, Name: "jp", Enabled: true, Tunnels: both, Country: "JP", CIDRs: []string{"198.51.100.0/24"}, KillSwitch: config.Ptr(true)},
		{ID: 3, Name: "jp or directly", Enabled: true, Tunnels: []string{"nyc"}, Country: "JP", CIDRs: []string{"192.0.2.0/24"}},
	}, nil)
	tokyo, nyc := r.e.tunnels["tokyo"], r.e.tunnels["nyc"]
	want := func(when, dst, via string) {
		t.Helper()
		got, err := r.get(t, dst+":443")
		if via == "" {
			if err == nil {
				t.Errorf("%s: went out: %q", when, got)
			}
			return
		}
		if got != via+":"+dst+":443" {
			t.Errorf("%s: %q (%v)", when, got, err)
		}
	}
	const any, jp, jpOrDirect = "203.0.113.1", "198.51.100.1", "192.0.2.1"
	want("nothing known", any, "tokyo")
	want("country not known yet", jp, "tokyo")
	want("country not known yet", jpOrDirect, "nyc")

	r.e.SetHealth(map[string]Health{"tokyo": {Of: tokyo, Down: true, Country: "JP"}, "nyc": {Of: nyc, Country: "US"}}, nil)
	want("first one down", any, "nyc")
	want("the only one there is down", jp, "tokyo")
	want("none there, no kill switch", jpOrDirect, "direct")

	r.e.SetHealth(map[string]Health{"tokyo": {Of: tokyo, Country: "DE"}, "nyc": {Of: nyc, Country: "US"}}, nil)
	want("none there, kill switch", jp, "")
	want("no country wanted", any, "tokyo")

	// After a change of network they may be on their way again: one that
	// is left out is not waited for.
	r.e.SetWaiting(map[string]time.Time{"nyc": time.Now().Add(time.Minute)})
	want("left out and connecting", jpOrDirect, "direct")
	if rt := r.e.plan(decide.Flow{Dst: netip.MustParseAddr(jpOrDirect)}); rt.hold || !rt.elsewhere {
		t.Errorf("%+v", rt)
	}
	r.e.SetWaiting(nil)

	// Both down: they are tried all the same.
	r.e.SetHealth(map[string]Health{"tokyo": {Of: tokyo, Down: true}, "nyc": {Of: nyc, Down: true}}, nil)
	want("both down", any, "tokyo")

	// The fastest first, unless it is down.
	r.e.SetHealth(nil, map[int]string{1: "nyc"})
	want("fastest", any, "nyc")
	want("another policy's", jp, "tokyo")
	r.e.SetHealth(map[string]Health{"nyc": {Of: nyc, Down: true}}, map[int]string{1: "nyc"})
	want("the fastest is down", any, "tokyo")

	// What was found about a tunnel that is no longer open.
	r.e.SetHealth(map[string]Health{"tokyo": {Of: nyc, Down: true, Country: "DE"}}, nil)
	want("opened anew", any, "tokyo")
	want("opened anew", jp, "tokyo")
}

// The tunnel to a saved router keeps its place whatever a check says.
func TestHealthKeepsTheRoutersTunnel(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"203.0.113.0/24"}}})
	tokyo, nyc := r.e.tunnels["tokyo"], r.e.tunnels["nyc"]
	r.e.SetHealth(map[string]Health{"tokyo": {Of: tokyo, Down: true, Country: "DE"}, "nyc": {Of: nyc}}, nil)
	v := decide.Verdict{Country: "JP", ViaTunnel: "tokyo"}
	tuns := []namedTunnel{{id: "tokyo", t: tokyo}, {id: "nyc", t: nyc}}
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	if why := r.e.wrongCountryLocked(v, "tokyo", tokyo); why != "" {
		t.Errorf("held to the country: %s", why)
	}
	if r.e.orderLocked(v, tuns); tuns[0].id != "tokyo" {
		t.Errorf("order: %v", tuns)
	}
	r.e.first = map[int]string{0: "nyc"}
	if r.e.orderLocked(v, tuns); tuns[0].id != "tokyo" {
		t.Errorf("the fastest before the router's: %v", tuns)
	}
	r.e.first = nil
	v.ViaTunnel = ""
	if r.e.orderLocked(v, tuns); tuns[0].id != "nyc" {
		t.Errorf("order without a router: %v", tuns)
	}
}

func TestTunnelUse(t *testing.T) {
	e := New(&world{})
	if u := e.TunnelUse("a"); !u.Last.IsZero() || !u.Any.IsZero() {
		t.Fatalf("not used: %+v", u)
	}
	e.noteUse("a", nil)
	if u := e.TunnelUse("a"); u.Last.IsZero() || !u.Failed.IsZero() || u.Any.IsZero() {
		t.Errorf("used: %+v", u)
	}
	e.noteUse("a", context.Canceled)
	if u := e.TunnelUse("a"); !u.Failed.IsZero() {
		t.Errorf("a connection given up counts against the tunnel: %+v", u)
	}
	e.noteUse("a", context.DeadlineExceeded)
	if u := e.TunnelUse("a"); u.Failed.IsZero() {
		t.Errorf("no answer in time: %+v", u)
	}
	if u := e.TunnelUse("b"); !u.Last.IsZero() || u.Any.IsZero() {
		t.Errorf("another tunnel: %+v", u)
	}
}
