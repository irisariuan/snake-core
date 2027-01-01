package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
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
	if silent || ctx.Err() != nil {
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
	r.e.led.fail(1, 8443, []string{"new.example"}, r.e.led.now())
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

// Each place of a rule is come to, all addresses of one are tried, and each of its ways.
func TestRedirectElseAll(t *testing.T) {
	defer func(was time.Duration) { ledPatience = was }(ledPatience)
	ledPatience = 200 * time.Millisecond
	want := func(what string, r *rig, dst, want string) {
		t.Helper()
		if got, err := r.get(t, dst); got != want {
			t.Errorf("%s: %q %v, want %q", what, got, err, want)
		}
	}
	r, d := elseRig(t, "old.example -> redirect(gone.example else gone2.example else new.example)")
	r.w.dns["gone2.example"] = nil
	if got := r.lookup(t, "old.example"); !slices.Equal(got, []string{"192.0.2.80"}) {
		t.Errorf("a third place: %v", got)
	}

	for _, silent := range []bool{false, true} {
		r, d = elseRig(t, "old.example -> redirect(two.example else second.example)")
		r.w.dns["two.example"] = []string{"192.0.2.81", "192.0.2.82"}
		r.lookup(t, "old.example")
		r.e.led = ledCache{}
		n := len(asked(r))
		want("the address of the lookup", r, "192.0.2.81:80", "tokyo:192.0.2.81:80")
		if all := asked(r); len(all) != n {
			t.Errorf("looked up once more: %v", all[n:])
		}
		d.dead["192.0.2.81:80"] = silent
		want("the other address of the place", r, "192.0.2.81:80", "tokyo:192.0.2.82:80")
		want("it is not left out", r, "192.0.2.82:80", "tokyo:192.0.2.82:80")
	}

	r, d = elseRig(t, "203.0.113.8 -> redirect(2001:db8::1 else 192.0.2.90)")
	want("the tunnel has no IPv6", r, "203.0.113.8:80", "tokyo:192.0.2.90:80")

	r, d = elseRig(t, "203.0.113.7 -> redirect(192.0.2.80 else 192.0.2.90, port: 81)", "203.0.113.8 -> redirect(192.0.2.80 else 192.0.2.91, port: 82)")
	d.dead["192.0.2.80:81"] = false
	want("dead at 81", r, "203.0.113.7:80", "tokyo:192.0.2.90:81")
	want("not at 82", r, "203.0.113.8:80", "tokyo:192.0.2.80:82")

	r = redirectRig(t, func(p *config.Policy) { kill(p); p.Tunnels = []string{"tokyo", "nyc"} }, "@rules 2.1", "203.0.113.7 -> redirect(192.0.2.80 else 192.0.2.90)")
	r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": &silentTunnel{fakeTunnel{w: r.w, id: "tokyo"}}, "nyc": &deadTunnel{fakeTunnel: fakeTunnel{w: r.w, id: "nyc"}}})
	want("the first tunnel is silent", r, "203.0.113.7:80", "nyc:192.0.2.80:80")

	r, d = elseRig(t, "203.0.113.7 -> redirect(192.0.2.80 else 192.0.2.90)")
	d.dead["192.0.2.80:80"] = true
	time.AfterFunc(50*time.Millisecond, r.e.NetworkChanged)
	want("the network changes meanwhile", r, "203.0.113.7:80", "tokyo:192.0.2.90:80")
	if r.e.led.fails(1, "192.0.2.80", 80) {
		t.Error("what failed on the network before counts on the new one")
	}
}

// A connection that went by the name of the place itself went to another port than the
// rule says: it is not taken for one that the rule led.
func TestRedirectPortPlain(t *testing.T) {
	r, d := elseRig(t, "old.example -> redirect(new.example, port: 8080)", "new.example")
	plainWeb(t, r)
	m := &mitm.Proxy{Path: filepath.Join(t.TempDir(), "ca.pem")}
	lines := config.Intercept{Lines: []string{"old.example"}}
	if err := m.Configure(config.MITM{On: true}, map[int]config.Intercept{1: lines, config.Led(1): lines}); err != nil {
		t.Fatal(err)
	}
	r.e.SetMITM(m)
	for _, c := range []struct{ name, got, tried string }{
		{"old.example", "tokyo new.example/", "192.0.2.80:8080"}, {"new.example", "tokyo old.example/", "192.0.2.80:80"},
	} {
		r.lookup(t, c.name)
		if got := r.plain(t, "192.0.2.80:80", "old.example", "/", 0); got != c.got {
			t.Errorf("after a lookup of %s: %q", c.name, got)
		}
		if all := d.tried(); !slices.Equal(all, []string{c.tried}) {
			t.Errorf("after a lookup of %s: tried %v", c.name, all)
		}
	}
}
