//go:build linux

package platform

import (
	"net/netip"
	"os"
	"slices"
	"testing"
)

// Needs root, like the other tests that change routes.
func TestRoutedNets(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	const own = "10.234.56.0/24"
	if _, err := run("ip", "route", "add", own, "dev", "lo"); err != nil {
		t.Skip(err)
	}
	defer run("ip", "route", "del", own, "dev", "lo")
	const hole = "10.234.0.0/17"
	if _, err := run("ip", "route", "add", "blackhole", hole); err != nil {
		t.Skip(err)
	}
	defer run("ip", "route", "del", "blackhole", hole)
	list := routedNets()
	if !slices.Contains(list, netip.MustParsePrefix(own)) {
		t.Errorf("%s missing in %v", own, list)
	}
	for _, p := range list {
		if p.Bits() == 0 {
			t.Error("the default route counts")
		}
	}
	var l linux
	if !l.OnNetwork(netip.MustParseAddr("10.234.56.7")) || l.OnNetwork(netip.MustParseAddr("10.234.57.7")) {
		t.Error("OnNetwork")
	}
}
