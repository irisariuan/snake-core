package engine

import (
	"net/netip"
	"testing"
	"time"
)

// A full memory of names takes new addresses without looking at all of them
// each time, and one it has costs no other its place.
func TestNamesWhenFull(t *testing.T) {
	const most = 4096
	n := newNames(most)
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}) }
	for i := range most {
		n.add(addr(i), []string{"a.example"}, time.Hour)
	}
	n.add(addr(7), []string{"b.example"}, time.Hour)
	if len(n.m) != most || n.get(addr(7))[0] != "b.example" {
		t.Errorf("%d names, %v", len(n.m), n.get(addr(7)))
	}
	n.add(addr(most), []string{"c.example"}, time.Hour)
	if l := len(n.m); l != most-most/32 || n.get(addr(most)) == nil {
		t.Errorf("%d names", l)
	}
}

func BenchmarkNamesWhenFull(b *testing.B) {
	n := newNames(65536)
	i := uint32(0)
	add := func() {
		i++
		n.add(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), []string{"a.example"}, time.Hour)
	}
	for range 65536 {
		add()
	}
	for b.Loop() {
		add()
	}
}
