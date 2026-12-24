package engine

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestNamesByName(t *testing.T) {
	n := newNames(10)
	a := netip.MustParseAddr("192.0.2.1")
	want := func(name string, chain ...string) {
		t.Helper()
		if got := n.getNamed(a, name); !reflect.DeepEqual(got, chain) {
			t.Errorf("%s: %v, want %v", name, got, chain)
		}
	}
	want("a.example", "a.example")
	n.add(a, []string{"a.example", "edge.cdn.example"}, time.Minute)
	n.add(a, []string{"nas.corp.example"}, time.Minute)
	n.add(a, []string{"b.example", "edge.cdn.example"}, time.Minute)
	want("a.example", "a.example", "edge.cdn.example")
	want("b.example", "b.example", "edge.cdn.example")
	want("nas", "nas", "nas.corp.example")
	want("new.example", "new.example", "b.example", "edge.cdn.example")
	if got := n.get(a); got[0] != "b.example" {
		t.Errorf("the last lookup: %v", got)
	}
	// Looked up again: once, and newest.
	n.add(a, []string{"a.example"}, time.Minute)
	want("a.example", "a.example")
	if e := n.entry(a); len(e.others) != 2 {
		t.Errorf("%v", e.others)
	}
	for i := range othersMax + 5 {
		n.add(a, []string{string(rune('a'+i)) + ".many.example"}, time.Minute)
	}
	if e := n.entry(a); len(e.others) != othersMax {
		t.Errorf("%d kept", len(e.others))
	}
	n.now = func() time.Time { return time.Now().Add(time.Hour) }
	want("b.many.example", "b.many.example")
}
