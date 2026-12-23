package rdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zone answers from a table: "name TYPE" -> PTR names or addresses. A name
// that is not there does not exist; "SERVFAIL" and "LOST" (the first question
// gets no answer) are special.
type zone struct {
	mu    sync.Mutex
	m     map[string][]string
	asked []string
}

func (z *zone) ask(ctx context.Context, q []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		panic(err)
	}
	qu := m.Questions[0]
	key := qu.Name.String() + " " + qu.Type.String()[4:]
	z.mu.Lock()
	vals, ok := z.m[key]
	again := slices.Contains(z.asked, key)
	z.asked = append(z.asked, key)
	z.mu.Unlock()
	m.Response, m.Additionals = true, nil
	if !ok {
		m.RCode = dnsmessage.RCodeNameError
	}
	for _, v := range vals {
		h := dnsmessage.ResourceHeader{Name: qu.Name, Class: qu.Class, TTL: 30}
		switch {
		case v == "LOST":
			if !again {
				<-ctx.Done()
				return nil
			}
		case v == "SERVFAIL":
			m.RCode = dnsmessage.RCodeServerFailure
		case qu.Type == dnsmessage.TypePTR:
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(v)}})
		case qu.Type == dnsmessage.TypeA:
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: netip.MustParseAddr(v).As4()}})
		default:
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(v).As16()}})
		}
	}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func never(string) bool { return false }

func TestLookup(t *testing.T) {
	const ptr = "10.113.0.203.in-addr.arpa. PTR"
	const ptr6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. PTR"
	for name, tc := range map[string]struct {
		zone map[string][]string
		addr string
		want []string
		err  bool
	}{
		"confirmed":           {zone: map[string][]string{ptr: {"Edge.Example."}, "edge.example. A": {"203.0.113.9", "203.0.113.10"}}, want: []string{"edge.example"}},
		"somebody else's":     {zone: map[string][]string{ptr: {"www.bank.example."}, "www.bank.example. A": {"198.51.100.1"}}},
		"name does not exist": {zone: map[string][]string{ptr: {"gone.example."}}},
		"one of two":          {zone: map[string][]string{ptr: {"a.example.", "b.example."}, "b.example. A": {"203.0.113.10"}}, want: []string{"b.example"}},
		"none":                {},
		"resolver fails":      {zone: map[string][]string{ptr: {"SERVFAIL"}}, err: true},
		"not confirmed: fail": {zone: map[string][]string{ptr: {"a.example."}, "a.example. A": {"SERVFAIL"}}, err: true},
		"odd name":            {zone: map[string][]string{ptr: {"a b.example.", "localhost.", "\x1b[31m.example."}}},
		"IPv6":                {zone: map[string][]string{ptr6: {"six.example."}, "six.example. AAAA": {"2001:db8::1"}}, addr: "2001:db8::1", want: []string{"six.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.addr == "" {
				tc.addr = "203.0.113.10"
			}
			z := &zone{m: tc.zone}
			got, err := Lookup(t.Context(), netip.MustParseAddr(tc.addr), z.ask, never)
			if !slices.Equal(got.Names, tc.want) || (err != nil) != tc.err {
				t.Errorf("%v %v, want %v (asked %v)", got, err, tc.want, z.asked)
			}
		})
	}
}

func TestLookupSkipsNames(t *testing.T) {
	z := &zone{m: map[string][]string{"10.113.0.203.in-addr.arpa. PTR": {"ads.example."}, "ads.example. A": {"203.0.113.10"}}}
	got, err := Lookup(t.Context(), netip.MustParseAddr("203.0.113.10"), z.ask, func(n string) bool { return n == "ads.example" })
	if len(got.Names) != 0 || err != nil || !slices.Equal(got.Skipped, []string{"ads.example"}) || len(z.asked) != 1 {
		t.Errorf("%v %v, asked %v", got, err, z.asked)
	}
}

func TestLookupAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{m: map[string][]string{"10.113.0.203.in-addr.arpa. PTR": {"LOST", "a.example."}, "a.example. A": {"203.0.113.10"}}}
		got, err := Lookup(t.Context(), netip.MustParseAddr("203.0.113.10"), z.ask, never)
		if !slices.Equal(got.Names, []string{"a.example"}) || err != nil {
			t.Errorf("%v %v", got, err)
		}
	})
}

func TestCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		a := netip.MustParseAddr("203.0.113.10")
		var n atomic.Int32
		names, fail := []string{"a.example"}, error(nil)
		look := func(ctx context.Context) (Found, error) {
			n.Add(1)
			time.Sleep(3 * time.Second)
			return Found{Names: names}, fail
		}
		get := func() []string {
			ctx, cancel := context.WithTimeout(t.Context(), Wait)
			defer cancel()
			return c.Names(ctx, a, never, look)
		}
		// Two at once ask once; the wait ends before the answer is there.
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				if got := get(); got != nil {
					t.Errorf("got %v", got)
				}
			})
		}
		wg.Wait()
		time.Sleep(2 * time.Second)
		if got := get(); !slices.Equal(got, names) || n.Load() != 1 {
			t.Errorf("%v after %d lookups", got, n.Load())
		}
		// Old and not answered: the names stay.
		time.Sleep(foundLife)
		fail = errors.New("no answer")
		if got := get(); !slices.Equal(got, names) {
			t.Errorf("%v", got)
		}
		time.Sleep(2 * time.Second)
		get()
		if n.Load() != 2 {
			t.Errorf("%d lookups, a failed one is not remembered", n.Load())
		}
		// Nobody was asked: the next connection asks.
		time.Sleep(failedLife)
		fail = ErrNoWay
		for range 2 {
			get()
			time.Sleep(2 * time.Second)
		}
		if n.Load() != 4 {
			t.Errorf("%d lookups", n.Load())
		}
	})
}

func TestCacheLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		var n atomic.Int32
		addr := func(i int) netip.Addr {
			return netip.MustParseAddr(fmt.Sprintf("203.%d.%d.%d", i>>16, i>>8&255, i&255))
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		for i := range 100 {
			c.Names(ctx, addr(i), never, func(ctx context.Context) (Found, error) {
				n.Add(1)
				<-ctx.Done()
				return Found{}, ctx.Err()
			})
		}
		synctest.Wait()
		if n.Load() != maxRunning {
			t.Errorf("%d lookups at once", n.Load())
		}
		// The others had no turn in time, or one that failed.
		time.Sleep(3 * lookupTime)
		synctest.Wait()
		if len(c.running) > 0 || len(c.turns) > 0 {
			t.Errorf("%d lookups do not end", len(c.running))
		}
		c.keep(addr(1), Found{Names: []string{"a.example"}}, nil)
		for i := range maxAddrs {
			c.keep(addr(1000+i), Found{}, nil)
		}
		if len(c.m) > maxAddrs || c.Known(addr(1)) == nil {
			t.Errorf("%d addresses, %v", len(c.m), c.Known(addr(1)))
		}
	})
}

func TestPublic(t *testing.T) {
	for a, want := range map[string]bool{
		"8.8.4.4": true, "2001:4860:4860::8844": true, "::ffff:8.8.4.4": true,
		"10.1.2.3": false, "192.168.1.1": false, "::ffff:172.16.0.9": false, "100.64.1.1": false, "169.254.1.1": false,
		"127.0.0.1": false, "224.0.0.251": false, "255.255.255.255": false, "0.0.0.0": false, "fd00::1": false, "fe80::1": false, "ff02::1": false, "::1": false,
	} {
		if Public(netip.MustParseAddr(a)) != want {
			t.Errorf("Public(%s) is not %v", a, want)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("no address is public")
	}
}

// More addresses at once than lookups may run: each gets its turn.
func TestCacheTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		var found atomic.Int32
		for i := range 3 * maxRunning {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), Wait)
				defer cancel()
				if c.Names(ctx, netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), never, func(context.Context) (Found, error) {
					time.Sleep(100 * time.Millisecond)
					return Found{Names: []string{"a.example"}}, nil
				}) != nil {
					found.Add(1)
				}
			}()
		}
		time.Sleep(Wait)
		synctest.Wait()
		if found.Load() != 3*maxRunning {
			t.Errorf("%d found", found.Load())
		}
	})
}

// A name one may not look up is looked up for the next who may, and until
// then nobody is asked again.
func TestCacheSkipped(t *testing.T) {
	var c Cache
	a := netip.MustParseAddr("203.0.113.1")
	z := &zone{m: map[string][]string{"1.113.0.203.in-addr.arpa. PTR": {"ads.example.", "b.example."}, "ads.example. A": {"203.0.113.1"}, "b.example. A": {"203.0.113.1"}}}
	get := func(skip func(string) bool) []string {
		return c.Names(t.Context(), a, skip, func(ctx context.Context) (Found, error) { return Lookup(ctx, a, z.ask, skip) })
	}
	noAds := func(n string) bool { return n == "ads.example" }
	for range 3 {
		if got := get(noAds); !slices.Equal(got, []string{"b.example"}) || len(z.asked) != 2 {
			t.Fatalf("%v, asked %v", got, z.asked)
		}
	}
	for range 2 {
		if got := get(never); !slices.Equal(got, []string{"ads.example", "b.example"}) || len(z.asked) != 5 {
			t.Fatalf("%v, asked %v", got, z.asked)
		}
	}
}
