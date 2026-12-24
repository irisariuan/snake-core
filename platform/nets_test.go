package platform

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

type netsHost struct {
	Host
	list  []netip.Prefix
	known bool
}

func (h netsHost) Networks() ([]netip.Prefix, bool) { return h.list, h.known }

func TestOnNetwork(t *testing.T) {
	list := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd12::/64"), netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("::/1")}
	h := &hosted{host: netsHost{list: list, known: true}}
	for a, want := range map[string]bool{
		"192.168.1.9": true, "::ffff:192.168.1.9": true, "192.168.2.9": false, "10.0.0.1": false,
		"fd12::9": true, "fd13::9": false, DNS6.String(): true,
	} {
		if got := h.OnNetwork(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
	if (&hosted{host: netsHost{known: true}}).OnNetwork(netip.MustParseAddr("10.0.0.1")) {
		t.Error("on no network")
	}
	// Not known: as before, private addresses are left alone.
	for _, u := range []*hosted{{host: netsHost{}}, {}} {
		if !u.OnNetwork(netip.MustParseAddr("10.0.0.1")) || u.OnNetwork(netip.MustParseAddr("192.0.2.1")) {
			t.Error("networks not known")
		}
	}
}

// The networks of this computer's own interfaces are found.
func TestInterfaceNets(t *testing.T) {
	var n nets
	for _, p := range interfaceNets() {
		if config.Private(p.Addr()) && !n.contains(p.Addr(), interfaceNets) {
			t.Errorf("%s not found", p)
		}
	}
}
