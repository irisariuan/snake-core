package ruleset

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/match"
)

// A router's view: sessions shared by name, connections told from time to
// time, sessions taken out when they end.
func TestSharedByName(t *testing.T) {
	now := time.Now()
	s := NewSessions()
	s.Now = func() time.Time { return now }
	s.TTL = func() time.Duration { return time.Minute }
	s.Member = func(share, device string) bool { return share == "kids" && (device == "ann" || device == "bob") }
	s.ByAddress = true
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
	seen := now
	now = now.Add(10 * time.Minute)
	if p := s.Sweep(); !slices.Equal(p, []int{1}) {
		t.Errorf("ended in %v", p)
	}
	if l := s.List(); len(l) != 1 || l[0].Addr != cdn || !l[0].InUse || l[0].Ends != seen.Add(time.Minute) {
		t.Fatalf("%+v", l)
	}
	// Its time counts from when that connection was last seen.
	s.SetOpen([]Open{{Device: "bob", Addr: cdn}})
	last := now
	now = now.Add(20 * time.Second)
	s.SetOpen(nil)
	now = last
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
	s.Used(1, "ann", ads) // its own, not those shared with it
	s.Used(1, "tv", ads)
	now = now.Add(4 * time.Minute)
	if what("tv", ads) != Drop {
		t.Error("the attempt did not count")
	}
	now = now.Add(2 * time.Minute)
	s.Sweep()
	s.Used(1, "tv", ads) // too late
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
	d := Compile("", []string{"route[share=kids]:x.example"}, nil, nil, nil)
	cdn := netip.MustParseAddr("192.0.2.1")
	var open []Open
	for i := range 250 {
		device := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String()
		for j := range 5 {
			d.Looked(s, 1, device, []string{string(rune('a'+j)) + ".x.example"}, []netip.Addr{cdn})
			open = append(open, Open{Device: device, Addr: cdn}, Open{Device: device, Addr: cdn, Names: []string{"a.x.example"}})
		}
	}
	if len(s.List()) == 0 {
		b.Fatal("no sessions")
	}
	s.SetOpen(open)
	for b.Loop() {
		s.SetOpen(open)
	}
}

// A device with too many sessions keeps the one that a connection uses, however
// long that has been open.
func TestTrimKeepsUsed(t *testing.T) {
	s := NewSessions()
	now := time.Now()
	s.Now = func() time.Time { return now }
	d := Compile("", []string{"route[ttl=1h]:x.example"}, nil, nil, nil)
	first := netip.MustParseAddr("192.0.2.1")
	d.Looked(s, 1, "tv", []string{"a.x.example"}, []netip.Addr{first})
	open := []Open{{"tv", []string{"a.x.example"}, first}}
	s.SetOpen(open)
	for i := range MaxSessions + 5 {
		now = now.Add(time.Millisecond)
		d.Looked(s, 1, "tv", []string{"b.x.example"}, []netip.Addr{netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})})
	}
	s.SetOpen(open)
	if _, n := s.Size("tv"); n > MaxSessions || n < MaxSessions/2 {
		t.Fatalf("%d sessions", n)
	}
	if !slices.ContainsFunc(s.List(), func(x Session) bool { return x.Addr == first }) {
		t.Error("the session in use is gone")
	}
}

func TestEnd(t *testing.T) {
	s := NewSessions()
	changed := 0
	s.OnChange = func() { changed++ }
	d := Compile("", []string{"route[ttl=-1]:a.example", "drop[ttl=5m;onlookup=1]:b.example"}, nil, nil, nil)
	addr := netip.MustParseAddr("192.0.2.1")
	d.Looked(s, 1, "tv", []string{"a.example"}, []netip.Addr{addr})
	d.Looked(s, 1, "tv", []string{"b.example"}, []netip.Addr{addr})
	s.Changed()
	l := s.List()
	if len(l) != 2 || !l[0].Permanent || l[0].TTL > 0 || !l[1].OnLookup || l[1].TTL != 5*time.Minute {
		t.Fatalf("%+v", l)
	}
	s.End(func(x SavedSession) bool { return x.Name == "a.example" })
	if l = s.List(); len(l) != 1 || l[0].Name != "b.example" || changed != 2 || !slices.Equal(s.Sweep(), []int{1}) {
		t.Errorf("%+v, %d changes", l, changed)
	}
}

func TestByAddress(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	d := Compile("", []string{"route[ttl=-1;set=toggle]:switch.example", "drop[ttl=5m]:other.example"}, nil, nil, nil)
	for _, by := range []bool{false, true} {
		s := NewSessions()
		s.ByAddress = by
		look := func(name string) (out []string) {
			d.Looked(s, 1, "tv", []string{name}, []netip.Addr{addr})
			for _, x := range s.List() {
				out = append(out, x.Name)
			}
			return out
		}
		look("a.switch.example")
		got := look("other.example")
		want := []string{"a.switch.example", "other.example"}
		if by {
			want = want[1:]
		}
		if !slices.Equal(got, want) {
			t.Errorf("%v: %q, want %q", by, got, want)
		}
		look("a.switch.example")
		got = look("b.switch.example") // switches the address off again
		if by && len(got) != 0 {
			t.Errorf("%q", got)
		}
		list := s.List()
		s2 := NewSessions()
		s2.ByAddress = by
		s2.Load(s.Permanent())
		for _, x := range s2.List() {
			if !slices.ContainsFunc(list, func(y Session) bool { return x.Name == y.Name }) {
				t.Errorf("%v: loaded %+v", by, x)
			}
		}
	}
}

// What a program decides itself lasts as what the rules decide, and a session
// keeps the longer of two times.
func TestDecide(t *testing.T) {
	now := time.Now()
	s := NewSessions()
	s.ByAddress, s.Limit = true, 32
	s.Now = func() time.Time { return now }
	s.Member = func(string, string) bool { return false }
	addr := netip.MustParseAddr("192.0.2.1")
	decide := func(rule string, d Decision) {
		d.Rule = rule
		s.Decide(1, "tv", []netip.Addr{addr}, d)
	}
	ends := func(want time.Duration, rule string, drop bool) {
		t.Helper()
		x, ok := s.At(1, "tv", addr)
		if !ok || x.Ends != now.Add(want) || x.Rule != rule || x.Drop != drop {
			t.Errorf("%v %+v, want %v %q", ok, x, want, rule)
		}
	}
	decide("a", Decision{Opts: match.Opts{TTL: time.Hour}})
	ends(time.Hour, "a", false)
	decide("b", Decision{Opts: match.Opts{TTL: time.Minute}})
	ends(time.Hour, "b", false)
	decide("", Decision{}) // no rule: nothing else changes
	ends(time.Hour, "b", false)
	decide("c", Decision{Drop: true, Opts: match.Opts{TTL: time.Minute}})
	ends(time.Minute, "c", true)
	decide("", Decision{})
	ends(SessionTTL, "", false)

	// Handed on, with a connection that keeps it.
	s2 := NewSessions()
	s2.ByAddress, s2.Now = true, s.Now
	s2.Restore(s.List())
	if a, b := s.List(), s2.List(); len(a) != 1 || len(b) != 1 || a[0].Ends != b[0].Ends || a[0].Rule != b[0].Rule {
		t.Errorf("%+v, handed on %+v", a, b)
	}
	s.SetOpen([]Open{{Device: "tv", Addr: addr}})
	s.Sweep()

	// Too many: those that end soonest go, not the one in use.
	now = now.Add(9 * time.Minute)
	s.Decide(1, "tv", []netip.Addr{netip.MustParseAddr("192.0.2.200")}, Decision{Rule: "p", Opts: match.Opts{TTL: -1}})
	for i := range 100 {
		s.Decide(1, "tv", []netip.Addr{netip.AddrFrom4([4]byte{198, 18, 0, byte(i)})}, Decision{Rule: "x", Opts: match.Opts{TTL: time.Duration(1+i) * time.Second}})
		if n := s.Len(); n > 32 {
			t.Fatalf("%d sessions", n)
		}
	}
	if x, ok := s.At(1, "tv", addr); !ok || !x.InUse {
		t.Error("the session in use is gone")
	}
	if x, ok := s.At(1, "tv", netip.MustParseAddr("192.0.2.200")); !ok || !x.Permanent {
		t.Error("the permanent session is gone")
	}
}

// A connection counts for a shared session as long as its device was meant:
// the group can change while it is open.
func TestSweepNotesUse(t *testing.T) {
	now, in := time.Now(), true
	s := NewSessions()
	s.ByAddress = true
	s.Now = func() time.Time { return now }
	s.Member = func(share, device string) bool { return in && device == "bob" }
	addr := netip.MustParseAddr("192.0.2.1")
	s.Decide(1, "tv", []netip.Addr{addr}, Decision{Rule: "a", Opts: match.Opts{TTL: time.Minute, Share: []string{"kids"}}})
	scan := func(after time.Duration) bool {
		now = now.Add(after)
		s.SetOpen([]Open{{Device: "bob", Addr: addr}})
		s.Sweep()
		_, ok := s.At(1, "tv", addr)
		return ok
	}
	for range 10 {
		if !scan(50 * time.Second) {
			t.Fatal("gone while in use")
		}
	}
	in = false
	if !scan(50 * time.Second) {
		t.Error("gone 50 s after its last use")
	}
	if scan(20 * time.Second) {
		t.Error("still there 70 s after its last use")
	}

	// Nor does one that began before its device was meant.
	s.Decide(1, "tv", []netip.Addr{addr}, Decision{Rule: "a", Opts: match.Opts{TTL: time.Minute, Share: []string{"kids"}}})
	scan(50 * time.Second)
	in = true
	now = now.Add(20 * time.Second)
	s.SetOpen(nil)
	s.Sweep()
	if _, ok := s.At(1, "tv", addr); ok {
		t.Error("kept by a connection from before")
	}
}
