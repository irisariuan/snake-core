package platform

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestRouteMatters(t *testing.T) {
	msg := func(typ byte, flags uint32) []byte {
		m := make([]byte, 92) // sizeof(struct rt_msghdr) on 64-bit macOS
		binary.LittleEndian.PutUint16(m, uint16(len(m)))
		m[2], m[3] = rtmVersion, typ
		binary.LittleEndian.PutUint32(m[8:], flags)
		return m
	}
	const up, gateway, static = 0x1, 0x2, 0x800
	for _, c := range []struct {
		name string
		m    []byte
		want bool
	}{
		{"default route added", msg(rtmAdd, up|gateway|static), true},
		{"default route deleted", msg(rtmDelete, up|gateway), true},
		{"address added", msg(rtmNewAddr, 0), true},
		{"interface up/down", msg(rtmIfInfo, 0), true},
		{"helper's own host route", msg(rtmAdd, up|gateway|rtfHost|static), false},
		{"ARP entry", msg(rtmAdd, up|rtfHost|rtfLLInfo|rtfWasCloned), false},
		{"route lookup", msg(0x4, up), false}, // RTM_GET
		{"short", []byte{1, 2}, false},
		{"other version", append([]byte{4, 0, 4}, 1), false},
	} {
		if got := routeMatters(c.m); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestAddrOn(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	for addrs, want := range map[string]string{
		"10.0.0.5/8,192.168.1.7/24,2001:db8::7/64": "192.168.1.7",
		"10.0.0.5/8,2001:db8::7/64":                "10.0.0.5",
		"2001:db8::7/64":                           "",
		"":                                         "",
	} {
		a, err := addrOn(addrs, gw)
		if want == "" && err == nil || want != "" && a.String() != want {
			t.Errorf("addrOn(%q) = %v, %v; want %q", addrs, a, err, want)
		}
	}
}
