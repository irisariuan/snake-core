package ruleset

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A router's view: sessions shared by name, connections told from time to
// time, sessions taken out when they end.
func TestSharedByName(t *testing.T) {
	now := time.Now()
	s := NewSessions()
	s.Now = func() time.Time { return now }
	s.TTL = func() time.Duration { return time.Minute }
	s.Member = func(share, device string) bool { return share == "kids" && (device == "ann" || device == "bob") }
	d := Compile("", []string{"route[share=kids]:cdn.example", "drop[share=kids;ttl=5m]:ads.example"}, nil, nil, nil)
	cdn, ads := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	what := func(device string, a netip.Addr) Found {
		return Match(1, []*Rules{d}, Flow{Device: device, Dst: a, Sessions: s}).What
	}
	d.Looked(s, 1, "tv", []string{"cdn.example"}, []netip.Addr{cdn})
	d.Looked(s, 1, "tv", []string{"ads.example"}, []netip.Addr{ads})
	for _, c := range []struct {
		device   string
		cdn, ads Found
	}{{"tv", Route, Drop}, {"ann", Route, Drop}, {"guest", None, None}} {
		if a, b := what(c.device, cdn), what(c.device, ads); a != c.cdn || b != c.ads {
			t.Errorf("%s: %v %v", c.device, a, b)
		}
	}
	if l := s.List(); len(l) != 2 || !slices.Equal(l[0].Share, []string{"kids"}) || l[0].Device != "tv" || l[0].Ends != now.Add(time.Minute) || l[1].Ends != now.Add(5*time.Minute) {
		t.Fatalf("%+v", l)
	}

	// A connection of a device it is shared with keeps it, another's not.
	s.SetOpen([]Open{{Device: "bob", Addr: cdn}, {Device: "guest", Addr: ads}})
	now = now.Add(10 * time.Minute)
	if p := s.Sweep(); !slices.Equal(p, []int{1}) {
		t.Errorf("ended in %v", p)
	}
	if l := s.List(); len(l) != 1 || l[0].Addr != cdn || !l[0].Ends.IsZero() {
		t.Fatalf("%+v", l)
	}
	// Its time counts from the end of that connection.
	s.SetOpen(nil)
	now = now.Add(59 * time.Second)
	if s.Sweep() != nil || what("ann", cdn) != Route {
		t.Error("ended early")
	}
	now = now.Add(2 * time.Second)
	if s.Sweep() == nil || what("ann", cdn) != None || len(s.List()) != 0 {
		t.Error("did not end")
	}
	if len(s.named)+len(s.opens)+len(s.names)+len(s.count)+len(s.m) != 0 {
		t.Errorf("left over: %+v", s)
	}

	// One that ended is told also when a connection took it out.
	d.Looked(s, 1, "tv", []string{"ads.example"}, []netip.Addr{ads})
	now = now.Add(6 * time.Minute)
	s.SetOpen([]Open{{Device: "tv", Addr: ads}})
	if p := s.Sweep(); !slices.Equal(p, []int{1}) || s.Sweep() != nil {
		t.Errorf("ended in %v", p)
	}
	s.SetOpen(nil)

	// An attempt renews what blocks.
	d.Looked(s, 1, "tv", []string{"ads.example"}, []netip.Addr{ads})
	now = now.Add(4 * time.Minute)
	s.Used(1, "guest", ads)
	s.Used(1, "ann", ads)
	now = now.Add(4 * time.Minute)
	if what("tv", ads) != Drop {
		t.Error("an attempt of a device it is shared with did not count")
	}
	now = now.Add(2 * time.Minute)
	s.Used(1, "ann", ads) // too late
	if what("tv", ads) != None {
		t.Error("an attempt brought back what had ended")
	}
}

// Conditions go by the connections of the last SetOpen.
func TestSetOpen(t *testing.T) {
	s := NewSessions()
	d := Compile("", []string{"if:video.example;then:route:cdn.example;else:drop:cdn.example"}, nil, nil, nil)
	cdn, video := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9")
	look := func() Found {
		d.Looked(s, 1, "tv", []string{"cdn.example"}, []netip.Addr{cdn})
		return Match(1, []*Rules{d}, Flow{Device: "tv", Dst: cdn, Sessions: s}).What
	}
	if got := look(); got != Drop {
		t.Errorf("nothing open: %v", got)
	}
	open := []Open{{"tv", []string{"video.example"}, video}}
	s.SetOpen(open)
	s.SetOpen(open)
	if got := look(); got != Route {
		t.Errorf("open: %v", got)
	}
	if n, _ := s.Size("tv"); n != 1 {
		t.Errorf("%d open", n)
	}
	s.SetOpen([]Open{{"tablet", []string{"video.example"}, video}})
	if got := look(); got != Drop {
		t.Errorf("another device's: %v", got)
	}
}

func BenchmarkSetOpen(b *testing.B) {
	s := NewSessions()
	s.Member = func(share, device string) bool { return share == "kids" }
	d := Compile("", []string{"route[share=kids]:example"}, nil, nil, nil)
	cdn := netip.MustParseAddr("192.0.2.1")
	var open []Open
	for i := range 250 {
		device := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String()
		for j := range 5 {
			d.Looked(s, 1, device, []string{string(rune('a'+j)) + ".example"}, []netip.Addr{cdn})
			open = append(open, Open{Device: device, Addr: cdn}, Open{Device: device, Addr: cdn, Names: []string{"a.example"}})
		}
	}
	for b.Loop() {
		s.SetOpen(open)
	}
}
