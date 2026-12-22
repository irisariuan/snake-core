package gateway

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

type fakeFW struct {
	mu     sync.Mutex
	real   string
	router string
	mac    string
	calls  []string
	fail   error
	noReal error // RefusesReal
}

func (f *fakeFW) RefusesReal(string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.noReal
}

// Forward records changes of interface ("" = stopped); a call again
// with the same interface is a refresh.
func (f *fakeFW) Forward(lan string, nets []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil && lan != "" {
		return f.fail
	}
	if lan != "" && len(nets) == 0 {
		panic("Forward without networks")
	}
	if n := len(f.calls); n == 0 && lan == "" || n > 0 && f.calls[n-1] == lan {
		return nil
	}
	f.calls = append(f.calls, lan)
	return nil
}

func (f *fakeFW) RealRouter() (netip.Addr, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.router == "" {
		return netip.Addr{}, "", errors.New("no router")
	}
	return netip.MustParseAddr(f.router), f.mac, nil
}

func (f *fakeFW) RealInterface() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.real == "" {
		return "", errors.New("no default route")
	}
	return f.real, nil
}

func (f *fakeFW) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func setIfs(t *testing.T, m map[string][]netip.Prefix) {
	t.Helper()
	old := interfaces
	interfaces = func() (map[string][]netip.Prefix, error) { return m, nil }
	t.Cleanup(func() { interfaces = old })
}

var a = netip.MustParseAddr

func TestDevicesAndStrangers(t *testing.T) {
	setIfs(t, map[string][]netip.Prefix{
		"lo":     pfx("127.0.0.1/8", "::1/128"),
		"eth0":   pfx("192.168.1.10/24", "fe80::1/64"),
		"docker": pfx("172.17.0.1/16"),
		"snake0": pfx("198.18.0.1/30"),
	})
	fw := &fakeFW{real: "eth0", router: "192.168.1.1", mac: "aa:bb:cc:00:00:01"}
	g := New(Options{Forwarder: fw})
	defer g.Close()
	if _, ok := g.Device(a("192.168.1.23")); ok || stranger(g, "8.8.8.8") {
		t.Fatal("off: no devices and no strangers")
	}
	home, err := g.Here()
	if err != nil || *home != (config.GatewayHome{Network: "192.168.1.0/24", Router: "192.168.1.1", MAC: "aa:bb:cc:00:00:01"}) {
		t.Fatalf("here: %+v %v", home, err)
	}
	if err := g.Apply(config.Gateway{On: true, Home: home, Devices: []config.GatewayDevice{{Name: "TV", Address: "192.168.1.50"}}}); err != nil {
		t.Fatal(err)
	}
	if fw.log() != "eth0" {
		t.Fatalf("forwarding: %q", fw.log())
	}
	for _, c := range []struct {
		src  string
		name string
		dev  bool
		str  bool
	}{
		{"192.168.1.50", "TV", true, false},
		{"192.168.1.23", "192.168.1.23", true, false},
		{"::ffff:192.168.1.23", "192.168.1.23", true, false},
		{"192.168.1.10", "", false, false}, // this computer
		{"198.18.0.1", "", false, false},   // the capture's address
		{"172.17.0.5", "", false, true},    // another network: containers reach the capture with NAT
		{"127.0.0.1", "", false, false},
		{"8.8.8.8", "", false, true},
		{"2001:db8::1", "", false, true},
	} {
		name, ok := g.Device(a(c.src))
		if ok != c.dev || name != c.name || stranger(g, c.src) != c.str {
			t.Errorf("%s: device %q %v, stranger %v", c.src, name, ok, stranger(g, c.src))
		}
	}
	st := g.Status()
	if !st.Running || st.Address != "192.168.1.10" || st.Network != "192.168.1.0/24" || st.DNS != "198.18.0.2" || st.Interface != "eth0" {
		t.Fatalf("status %+v", st)
	}
	// Off: forwarding stops, nothing is a device or a stranger.
	if err := g.Apply(config.Gateway{}); err != nil {
		t.Fatal(err)
	}
	if fw.log() != "eth0," {
		t.Fatalf("forwarding: %q", fw.log())
	}
	if _, ok := g.Device(a("192.168.1.23")); ok || stranger(g, "8.8.8.8") {
		t.Fatal("off again: no devices and no strangers")
	}
}

// The chosen interface changes: forwarding follows it.
func TestFollowsInterface(t *testing.T) {
	m := map[string][]netip.Prefix{"eth0": pfx("192.168.1.10/24"), "wlan0": pfx("10.1.2.3/24")}
	setIfs(t, m)
	// Neither is the real network's interface (no default route).
	fw := &fakeFW{router: "192.168.1.1"}
	g := New(Options{Forwarder: fw})
	defer g.Close()
	if err := g.Apply(config.Gateway{On: true, Interface: "eth0"}); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(config.Gateway{On: true, Interface: "wlan0"}); err != nil {
		t.Fatal(err)
	}
	g.NetworkChanged()
	if fw.log() != "eth0,wlan0" {
		t.Fatalf("forwarding: %q", fw.log())
	}
	if _, ok := g.Device(a("192.168.1.23")); ok {
		t.Fatal("the old network's addresses are no devices any more")
	}
	if n, ok := g.Device(a("10.1.2.9")); !ok || n != "10.1.2.9" {
		t.Fatal("the new network's addresses are devices")
	}
	// Following the real network, with none: forwarding stops, the
	// error says why.
	fw.mu.Lock()
	fw.real = ""
	fw.mu.Unlock()
	g.Apply(config.Gateway{On: true, Home: &config.GatewayHome{Network: "10.1.2.0/24", Router: "10.1.2.1"}})
	if st := g.Status(); st.Running || !strings.Contains(st.Error, "no network") || fw.log() != "eth0,wlan0," {
		t.Fatalf("status %+v, forwarding %q", st, fw.log())
	}
	g.Close()
	if fw.log() != "eth0,wlan0," {
		t.Fatalf("Close forwarded again: %q", fw.log())
	}
}

func TestCannotRun(t *testing.T) {
	setIfs(t, map[string][]netip.Prefix{"eth0": pfx("192.168.1.10/24")})
	g := New(Options{})
	defer g.Close()
	if !g.CannotRun() || g.Apply(config.Gateway{On: true}) == nil || g.Status().Running {
		t.Fatal("no forwarder: gateway mode cannot run")
	}
	fw := &fakeFW{fail: errors.New("refused")}
	g2 := New(Options{Forwarder: fw})
	defer g2.Close()
	if err := g2.Apply(config.Gateway{On: true, Interface: "eth0"}); err == nil || g2.Status().Running {
		t.Fatal("a refused Forward must leave it stopped")
	}
	if _, ok := g2.Device(a("192.168.1.23")); ok {
		t.Fatal("stopped: no devices")
	}
	// Windows: not on the real network, whatever home is recorded, and
	// not any more when the devices' interface becomes the real one.
	fw4 := &fakeFW{real: "wlan0", noReal: errors.New("not on the real network")}
	g4 := New(Options{Forwarder: fw4})
	defer g4.Close()
	if err := g4.Apply(config.Gateway{On: true, Interface: "eth0"}); err != nil || !g4.Status().Running {
		t.Fatalf("another network than the real one: %v", err)
	}
	fw4.mu.Lock()
	fw4.real = "eth0"
	fw4.mu.Unlock()
	g4.op.Lock()
	err := g4.lookLocked()
	g4.op.Unlock()
	if err == nil || g4.Status().Running || !strings.Contains(g4.Status().Error, "not on the real network") || fw4.log() != "eth0," {
		t.Fatalf("on the real network: %v, %+v, %q", err, g4.Status(), fw4.log())
	}
	g3 := New(Options{Forwarder: &fakeFW{real: "eth0"}})
	defer g3.Close()
	if err := g3.Apply(config.Gateway{On: true, Interface: "eth9"}); err == nil || !strings.Contains(err.Error(), "eth9") {
		t.Fatalf("missing interface: %v", err)
	}
}

// Following the real network, gateway mode runs only on the network it
// was switched on at: elsewhere it pauses, and comes back at home.
func TestHomeNetworkOnly(t *testing.T) {
	m := map[string][]netip.Prefix{"wlan0": pfx("192.168.1.10/24")}
	old := interfaces
	var mu sync.Mutex
	interfaces = func() (map[string][]netip.Prefix, error) {
		mu.Lock()
		defer mu.Unlock()
		return m, nil
	}
	defer func() { interfaces = old }()
	fw := &fakeFW{real: "wlan0", router: "192.168.1.1", mac: "aa:bb:cc:00:00:01"}
	g := New(Options{Forwarder: fw})
	defer g.Close()
	home, _ := g.Here()
	if err := g.Apply(config.Gateway{On: true, Home: home}); err != nil || !g.Status().Running {
		t.Fatalf("at home: %v %+v", err, g.Status())
	}
	// A café with the same addresses but another router.
	fw.mu.Lock()
	fw.mac = "11:22:33:44:55:66"
	fw.mu.Unlock()
	g.NetworkChanged()
	if st := g.Status(); st.Running || !strings.Contains(st.Error, "paused") || stranger(g, "192.168.1.23") {
		t.Fatalf("at the café: %+v", st)
	}
	if _, ok := g.Device(a("192.168.1.23")); ok {
		t.Fatal("at the café: no devices")
	}
	if fw.log() != "wlan0," {
		t.Fatalf("forwarding: %q", fw.log())
	}
	// Another network altogether.
	mu.Lock()
	m = map[string][]netip.Prefix{"wlan0": pfx("10.0.0.7/24")}
	mu.Unlock()
	fw.mu.Lock()
	fw.mac, fw.router = "", "10.0.0.1"
	fw.mu.Unlock()
	g.NetworkChanged()
	if g.Status().Running {
		t.Fatal("on another network: paused")
	}
	// Home again.
	mu.Lock()
	m = map[string][]netip.Prefix{"wlan0": pfx("192.168.1.10/24")}
	mu.Unlock()
	fw.mu.Lock()
	fw.mac, fw.router = "aa:bb:cc:00:00:01", "192.168.1.1"
	fw.mu.Unlock()
	g.NetworkChanged()
	if !g.Status().Running || fw.log() != "wlan0,,wlan0" {
		t.Fatalf("home again: %+v %q", g.Status(), fw.log())
	}
	// The router's hardware address is not known for a moment: it goes
	// on, unless the network changed.
	fw.mu.Lock()
	fw.mac = ""
	fw.mu.Unlock()
	if g.look(false); !g.Status().Running {
		t.Fatalf("router's address unknown: %+v", g.Status())
	}
	if g.NetworkChanged(); g.Status().Running {
		t.Fatal("another network, maybe: it must wait")
	}
	if g.look(false); g.Status().Running {
		t.Fatal("still not known: it must wait")
	}
	fw.mu.Lock()
	fw.mac = "aa:bb:cc:00:00:01"
	fw.mu.Unlock()
	if g.look(false); !g.Status().Running {
		t.Fatalf("known again: %+v", g.Status())
	}
	// The network goes (seen by a look) and comes back: chosen by name,
	// it goes on, but must see the router again.
	byName := config.Gateway{On: true, Interface: "wlan0", Home: home}
	if err := g.Apply(byName); err != nil || !g.Status().Running {
		t.Fatalf("by name at home: %v", err)
	}
	fw.mu.Lock()
	fw.real, fw.mac = "", ""
	fw.mu.Unlock()
	g.look(false)
	fw.mu.Lock()
	fw.real = "wlan0"
	fw.mu.Unlock()
	if g.look(false); g.Status().Running {
		t.Fatal("back, router not seen yet: it must wait")
	}
	if _, err := g.Here(); err == nil {
		t.Fatal("a home without its router's address must not be recorded")
	}
	fw.mu.Lock()
	fw.mac = "aa:bb:cc:00:00:01"
	fw.mu.Unlock()
	noMAC := *home
	noMAC.MAC = ""
	if g.Apply(config.Gateway{On: true, Home: &noMAC}); g.Status().Running {
		t.Fatal("a home without its router's address: it must not run")
	}
	// No home recorded: it does not run.
	g.Apply(config.Gateway{On: true})
	if g.Status().Running {
		t.Fatal("no home: it must not run")
	}
	// The real network's interface chosen by name: the home check
	// still holds.
	fw.mu.Lock()
	fw.mac = "11:22:33:44:55:66"
	fw.mu.Unlock()
	g.Apply(config.Gateway{On: true, Interface: "wlan0", Home: home})
	if st := g.Status(); st.Running || !strings.Contains(st.Error, "paused") {
		t.Fatalf("wlan0 by name at the café: %+v", st)
	}
}

func stranger(g *Gateway, src string) bool {
	s, running := g.Stranger(netip.MustParseAddr(src))
	return s && running
}
