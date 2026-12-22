//go:build linux

package platform

import (
	"net"
	"net/netip"
	"testing"
)

// This computer's own addresses count, whichever interface has them, and
// no others.
func TestLocal(t *testing.T) {
	l := &linux{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	own := []netip.Addr{Addr4.Addr(), Addr6.Addr(), netip.MustParseAddr("::ffff:127.0.0.1")}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
			own = append(own, p.Addr())
		}
	}
	for _, a := range own {
		if !l.Local(a) {
			t.Errorf("%s does not count as this computer's", a)
		}
	}
	for _, a := range []string{"192.0.2.99", "198.18.0.2", "255.255.255.255", "2001:db8::99"} {
		if l.Local(netip.MustParseAddr(a)) {
			t.Errorf("%s counts as this computer's", a)
		}
	}
}

func BenchmarkLocal(b *testing.B) {
	l := &linux{}
	a := netip.MustParseAddr("192.0.2.99")
	for b.Loop() {
		l.Local(a)
	}
}
