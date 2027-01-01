package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// deadTunnel is a tunnel where some places do not answer: at once, or not before the
// caller gives up.
type deadTunnel struct {
	fakeTunnel
	mu     sync.Mutex
	dead   map[string]bool // true: silent
	dialed []string
}

func (t *deadTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t.mu.Lock()
	silent, dead := t.dead[address]
	if network == "tcp" {
		t.dialed = append(t.dialed, address)
	}
	t.mu.Unlock()
	if silent {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if dead {
		return nil, errors.New("connection refused")
	}
	return t.fakeTunnel.DialContext(ctx, network, address)
}

func (t *deadTunnel) tried() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.dialed
	t.dialed = nil
	return out
}

func elseRig(t *testing.T, lines ...string) (*rig, *deadTunnel) {
	r := redirectRig(t, kill, append([]string{"@rules 2.1"}, lines...)...)
	r.w.dns["second.example"] = []string{"192.0.2.90"}
	r.w.dns["gone.example"] = nil
	d := &deadTunnel{fakeTunnel: fakeTunnel{w: r.w, id: "tokyo", dns: []netip.Addr{netip.MustParseAddr("10.64.0.1")}}, dead: map[string]bool{}}
	r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": d})
	return r, d
}

// A redirect can name another port, and places to try where the first one cannot be reached.
func TestRedirectElse(t *testing.T) {
	r, d := elseRig(t, "old.example or 203.0.113.7 -> redirect(new.example else second.example, port: 8443)")
	want := func(what, got string, tried ...string) {
		t.Helper()
		c, err := r.get(t, "203.0.113.7:80")
		if c != got || (got == "") != (err != nil) {
			t.Errorf("%s: %q %v, want %q", what, c, err, got)
		}
		if all := d.tried(); !slices.Equal(all, tried) {
			t.Errorf("%s: tried %v, want %v", what, all, tried)
		}
	}
	first, second := "192.0.2.80:8443", "192.0.2.90:8443"
	want("the first", "tokyo:"+first, first)
	d.dead[first] = false
	want("it is refused there", "tokyo:"+second, first, second)
	want("left out", "tokyo:"+second, second)
	n := newest(r.e)
	want("still", "tokyo:"+second, second)
	if v := last(t, r.e, n, "203.0.113.7:80").Verdict; v.Redirect != "second.example" || v.RedirectPort != 8443 {
		t.Errorf("the record: %+v", v)
	}
	r.e.NetworkChanged()
	want("another network", "tokyo:"+second, first, second)
	r.e.led.forgetFailed()
	d.dead[second] = false
	want("both are", "", first, second)
	want("nothing is left out then", "", first, second)
	delete(d.dead, first)
	want("it is back", "tokyo:"+first, first)
	defer func(was time.Duration) { ledPatience = was }(ledPatience)
	ledPatience = 50 * time.Millisecond
	delete(d.dead, second)
	d.dead[first] = true
	want("it is silent", "tokyo:"+second, first, second)
}

// A place without an address is no place, and the program is told of the next one.
func TestRedirectElseNoAddress(t *testing.T) {
	r, d := elseRig(t, "old.example or 203.0.113.7 -> redirect(gone.example else new.example)")
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("%q %v", got, err)
	}
	r.e.led.forgetFailed()
	if got := r.lookup(t, "old.example"); !slices.Equal(got, []string{"192.0.2.80"}) {
		t.Errorf("lookup: %v", got)
	}
	r.e.led = ledCache{}
	r.w.dnsVia = map[string][]string{"tokyo gone.example": {"SERVFAIL"}}
	if got := r.lookup(t, "old.example"); !slices.Equal(got, []string{"192.0.2.80"}) {
		t.Errorf("lookup, its resolver cannot say: %v", got)
	}
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("its resolver cannot say: %q %v", got, err)
	}
	d.tried()
	if got, err := r.get(t, "192.0.2.80:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("by the address of the lookup: %q %v", got, err)
	}
}

// What drop refuses, and a tunnel that is down, are no reason to go elsewhere.
func TestRedirectElseNot(t *testing.T) {
	r, d := elseRig(t, "203.0.113.7 -> redirect(new.example else second.example, port: 8443)", "192.0.2.80 and port == 8443 -> drop")
	if got, err := r.get(t, "203.0.113.7:80"); err == nil || len(d.tried()) > 0 {
		t.Errorf("past drop: %q", got)
	}
	r, d = elseRig(t, "203.0.113.7 -> redirect(new.example else second.example)", "192.0.2.80 and port == 8443 -> drop")
	if got, err := r.get(t, "203.0.113.7:80"); err != nil || got != "tokyo:192.0.2.80:80" {
		t.Errorf("drop is for another port: %q %v", got, err)
	}
	d.tried()
	r.e.HoldTimeout = 50 * time.Millisecond
	r.e.Set(r.e.dec, nil)
	if got, err := r.get(t, "203.0.113.7:80"); err == nil || len(d.tried()) > 0 || r.e.led.fails(1, "new.example", 80) {
		t.Errorf("without a tunnel: %q", got)
	}
}

// Of datagrams nothing says that they do not arrive.
func TestRedirectElseUDP(t *testing.T) {
	r, _ := elseRig(t, "203.0.113.7 -> redirect(new.example else second.example, port: 8443)")
	r.e.led.fail(1, 443, []string{"new.example"})
	f := decide.Flow{Dst: netip.MustParseAddr("203.0.113.7"), Network: "udp", Port: 443}
	rt := r.e.plan(f)
	to := netip.MustParseAddrPort("203.0.113.7:443")
	c, _, _, err := r.e.dialLed(t.Context(), f, &rt, "udp", &to)
	if err != nil || to.String() != "192.0.2.80:8443" || rt.v.Redirect != "new.example" {
		t.Fatalf("%v %v %+v", to, err, rt.v)
	}
	c.Close()
}

// Interception opens a led site if one of the places is another name: which one it is
// shows only later.
func TestRedirectElseOpener(t *testing.T) {
	for _, c := range []struct {
		to   string
		want int
	}{{"192.0.2.1 else 192.0.2.2", 1}, {"192.0.2.1 else new.example", config.Led(1)}} {
		r, _ := elseRig(t, "203.0.113.7 -> redirect("+c.to+")")
		if got := r.e.opener(r.e.plan(decide.Flow{Dst: netip.MustParseAddr("203.0.113.7"), Network: "tcp", Port: 443}).v); got != c.want {
			t.Errorf("%s: %d, want %d", c.to, got, c.want)
		}
	}
}
