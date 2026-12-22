package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestResolveRemotes(t *testing.T) {
	calls := 0
	lookup := func(_ context.Context, host string) (netip.Addr, error) {
		calls++
		switch host {
		case "vpn.example.com":
			return netip.MustParseAddr("203.0.113.7"), nil
		case "mote":
			return netip.MustParseAddr("198.51.100.1"), nil
		}
		return netip.Addr{}, errors.New("no such host")
	}
	in := "client\nremote vpn.example.com 1194 udp\n  remote   vpn.example.com 443 tcp\nremote 192.0.2.1 1194\nremote gone.example 1194\nremote mote\n# remote vpn.example.com\n<connection>\nremote vpn.example.com 1194\n</connection>\n"
	want := "client\nremote 203.0.113.7 1194 udp\n  remote   203.0.113.7 443 tcp\nremote 192.0.2.1 1194\nremote gone.example 1194\nremote 198.51.100.1\n# remote vpn.example.com\n<connection>\nremote 203.0.113.7 1194\n</connection>\n"
	if got := resolveRemotes(context.Background(), in, lookup); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if calls != 3 {
		t.Fatalf("each name should be looked up once, got %d lookups", calls)
	}
}

func TestIPv4First(t *testing.T) {
	a := netip.MustParseAddr
	got := ipv4First([]netip.Addr{a("2001:db8::1"), a("::ffff:192.0.2.9"), a("192.0.2.8")})
	if want := []netip.Addr{a("192.0.2.9"), a("192.0.2.8"), a("2001:db8::1")}; !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestPickAddr(t *testing.T) {
	a, err := pickAddr([]netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:192.0.2.9")}, "h")
	if err != nil || a.String() != "192.0.2.9" {
		t.Fatalf("got %v %v", a, err)
	}
	if a, _ := pickAddr([]netip.Addr{netip.MustParseAddr("2001:db8::1")}, "h"); a.String() != "2001:db8::1" {
		t.Fatalf("IPv6 only: got %v", a)
	}
	if _, err := pickAddr(nil, "h"); err == nil {
		t.Fatal("no addresses should be an error")
	}
}
