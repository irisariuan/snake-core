package platform

import (
	"net/netip"
	"testing"
)

func TestLeaves(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	if !leaves(lo, Addr4.Addr(), lo) {
		t.Error("127.0.0.1 is reached from itself")
	}
	if leaves(lo, Addr4.Addr(), Addr6.Addr()) {
		t.Error("127.0.0.1 is not reached through the capture")
	}
}
