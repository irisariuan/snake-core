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

// What has run out does not stay in the memory of a core that runs for weeks.
func TestOldNamesGo(t *testing.T) {
	n, now := newNames(50000), time.Now()
	n.now = func() time.Time { return now }
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	res := netip.MustParseAddrPort("192.168.1.1:53")
	day := func(from int) {
		for i := from; i < from+1000; i++ {
			name := addr(i).String() + ".example"
			n.add(addr(i), []string{name, "cdn.example"}, time.Minute)
			n.learnAlias(answer{chain: []string{name, "cdn.example"}, addrs: []netip.Addr{addr(i)}})
			n.askedAt(name, res)
		}
	}
	for i := range 30 {
		day(i * 1000)
		now = now.Add(25 * time.Hour)
	}
	n.add(addr(99999), []string{"late.example"}, time.Minute)
	if len(n.m) != 1 || len(n.aliases) != 0 {
		t.Errorf("%d addresses and %d aliases stay", len(n.m), len(n.aliases))
	}

	// What still counts stays, each for its own time.
	day(0)
	name := addr(5).String() + ".example"
	now = now.Add(tidyEvery)
	n.add(addr(99998), []string{"more.example"}, time.Minute)
	if got := n.get(addr(5)); len(n.m) != 1002 || len(got) != 2 {
		t.Errorf("%d addresses, %v", len(n.m), got)
	}
	now = now.Add(time.Hour)
	n.add(addr(99998), []string{"more.example"}, time.Minute)
	if _, ok := n.resolverOf(name); len(n.m) != 1 || n.alias(name).chain == nil || !ok {
		t.Errorf("%d addresses, %+v, its resolver: %v", len(n.m), n.alias(name), ok)
	}
	// A tunnel that did not know the name is left out for as long as was said,
	// also where the chain has run out before.
	n.avoidTunnel([]string{name, "cdn.example"}, "tokyo", unknownLife)
	now = now.Add(23 * time.Hour)
	if r, _ := n.resolverOf(name); r != res {
		t.Errorf("its resolver is forgotten: %v", r)
	}
	n.add(addr(99998), []string{"more.example"}, time.Minute)
	if n.alias(name).chain != nil {
		t.Error("the chain counts for too long")
	}
	n.learnAlias(answer{chain: []string{name, "cdn.example"}, addrs: []netip.Addr{addr(5)}})
	if until := n.alias(name).avoid["tokyo"]; until.IsZero() {
		t.Error("the tunnel is asked again")
	}
}
