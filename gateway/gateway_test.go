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
	mu    sync.Mutex
	real  string
	calls []string
	fail  error
}

func (f *fakeFW) Forward(lan string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil && lan != "" {
		return f.fail
	}
	f.calls = append(f.calls, lan)
	return nil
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
	fw := &fakeFW{real: "eth0"}
	g := New(Options{Forwarder: fw})
	defer g.Close()
	if _, ok := g.Device(a("192.168.1.23")); ok || g.Stranger(a("8.8.8.8")) {
		t.Fatal("off: no devices and no strangers")
	}
	if err := g.Apply(config.Gateway{On: true, Devices: []config.GatewayDevice{{Name: "TV", Address: "192.168.1.50"}}}); err != nil {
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
		{"172.17.0.5", "", false, false},   // a container: a program of this computer
		{"127.0.0.1", "", false, false},
		{"8.8.8.8", "", false, true},
		{"2001:db8::1", "", false, true},
	} {
		name, ok := g.Device(a(c.src))
		if ok != c.dev || name != c.name || g.Stranger(a(c.src)) != c.str {
			t.Errorf("%s: device %q %v, stranger %v", c.src, name, ok, g.Stranger(a(c.src)))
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
	if _, ok := g.Device(a("192.168.1.23")); ok || g.Stranger(a("8.8.8.8")) {
		t.Fatal("off again: no devices and no strangers")
	}
}

// The real network moves: forwarding follows it.
func TestFollowsRealNetwork(t *testing.T) {
	m := map[string][]netip.Prefix{"eth0": pfx("192.168.1.10/24"), "wlan0": pfx("10.1.2.3/24")}
	setIfs(t, m)
	fw := &fakeFW{real: "eth0"}
	g := New(Options{Forwarder: fw})
	defer g.Close()
	if err := g.Apply(config.Gateway{On: true}); err != nil {
		t.Fatal(err)
	}
	fw.mu.Lock()
	fw.real = "wlan0"
	fw.mu.Unlock()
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
	// No network: forwarding stops, the error says why.
	fw.mu.Lock()
	fw.real = ""
	fw.mu.Unlock()
	g.NetworkChanged()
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
	fw := &fakeFW{real: "eth0", fail: errors.New("refused")}
	g2 := New(Options{Forwarder: fw})
	defer g2.Close()
	if err := g2.Apply(config.Gateway{On: true}); err == nil || g2.Status().Running {
		t.Fatal("a refused Forward must leave it stopped")
	}
	if _, ok := g2.Device(a("192.168.1.23")); ok {
		t.Fatal("stopped: no devices")
	}
	g3 := New(Options{Forwarder: &fakeFW{real: "eth0"}})
	defer g3.Close()
	if err := g3.Apply(config.Gateway{On: true, Interface: "eth9"}); err == nil || !strings.Contains(err.Error(), "eth9") {
		t.Fatalf("missing interface: %v", err)
	}
}
