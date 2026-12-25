package engine

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// asked reports whether the world was asked name, or got any
// connection, the given way.
func (w *world) askedVia(via, name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Contains(w.asked, via+" "+name)
}

// While a policy's tunnel is on its way (starting, no network,
// reconnecting after a network change or wake), nothing of the policy
// goes out directly, even with its kill switch off: connections and
// lookups wait for the tunnel or are refused. Leak protection holds
// throughout. Once the tunnel has really failed (no longer waiting),
// the kill switch's fallback applies again.
func TestNoLeakWhileTunnelWaits(t *testing.T) {
	pols := []config.Policy{{ID: 1, Name: "loose", Enabled: true, Tunnels: []string{"tokyo"},
		CIDRs: []string{"198.51.100.0/24"}, Domains: []string{"**.cdn.example"},
		Leak: config.Leak{BlockDoT: config.Ptr(true), IPv6: config.LeakIPv6Block}}}
	var cfg *config.Config
	r := newRigWith(t, pols, func(c *config.Config) { c.OtherDNS = "nyc"; cfg = c })
	r.e.HoldTimeout = 300 * time.Millisecond
	tokyo := &fakeTunnel{w: r.w, id: "tokyo"}
	nyc := &fakeTunnel{w: r.w, id: "nyc"}
	dec := decide.New(cfg, nil)

	// mark is taken before a step; noDirect after it waits until the
	// step is fully written down (see settle) and then checks that
	// nothing went out directly. A refusal reaches the program before
	// its record is written, so scanning at once could miss a late
	// record that went out directly and pass over a leak.
	type mark struct{ seq, dns uint64 }
	now := func() mark { return mark{newest(r.e), r.e.dns.Load()} }
	noDirect := func(what string, m mark, keys ...string) {
		t.Helper()
		settle(t, r.e, m.seq, m.dns, keys...)
		for _, rec := range r.e.Records() {
			if rec.Via == "direct" {
				t.Fatalf("%s: went out directly: %+v", what, rec)
			}
		}
		r.w.mu.Lock()
		defer r.w.mu.Unlock()
		for _, a := range append(slices.Clone(r.w.asked), r.w.askedAt...) {
			if strings.HasPrefix(a, "direct ") {
				t.Fatalf("%s: asked directly: %s", what, a)
			}
		}
	}

	// 1. Starting: the tunnels are not up yet.
	r.e.Set(dec, map[string]Tunnel{})
	r.e.SetWaiting(map[string]time.Time{"tokyo": {}, "nyc": {}})
	m := now()
	if got, err := r.get(t, "198.51.100.1:443"); err == nil {
		t.Fatalf("starting: connected %q", got)
	}
	if rec := last(t, r.e, m.seq, "198.51.100.1:443"); rec.Via != "block" || !strings.Contains(rec.Error, "still connecting") {
		t.Fatalf("starting: %+v", rec)
	}
	// Each lookup gets its own time: with one shared, the first used it
	// all up and the second gave up before it was ever sent.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if a, err := r.tnet.LookupContextHost(ctx, "edge.cdn.example"); err == nil {
		t.Fatalf("starting: a policy name resolved: %v", a)
	}
	cancel()
	// A name no policy takes goes through other_dns, which is starting.
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	if a, err := r.tnet.LookupContextHost(ctx, "plain.example"); err == nil {
		t.Fatalf("starting: an other_dns name resolved: %v", a)
	}
	cancel()
	noDirect("starting", m, "198.51.100.1:443", "edge.cdn.example", "plain.example")

	// 2. A connection made while the tunnel starts waits for it.
	got := make(chan string, 1)
	r.e.HoldTimeout = 3 * time.Second
	go func() { s, _ := r.get(t, "198.51.100.2:443"); got <- s }()
	time.Sleep(200 * time.Millisecond)
	r.e.Set(dec, map[string]Tunnel{"tokyo": tokyo, "nyc": nyc})
	if s := <-got; s != "tokyo:198.51.100.2:443" {
		t.Fatalf("held connection: %q", s)
	}
	r.e.HoldTimeout = 300 * time.Millisecond

	// 3. Reconnecting after a network change: the tunnel is there but
	// cannot carry anything yet.
	r.e.SetWaiting(map[string]time.Time{"tokyo": time.Now().Add(time.Minute), "nyc": time.Now().Add(time.Minute)})
	r.w.mu.Lock()
	r.w.down["tokyo"], r.w.down["nyc"] = true, true
	r.w.mu.Unlock()
	m = now()
	if got, err := r.get(t, "198.51.100.3:443"); err == nil {
		t.Fatalf("reconnecting: connected %q", got)
	}
	if rec := last(t, r.e, m.seq, "198.51.100.3:443"); rec.Via != "block" || !strings.Contains(rec.Error, "not let out directly") {
		t.Fatalf("reconnecting: %+v", rec)
	}
	// The engine never answers a lookup its tunnel cannot carry, so the
	// program waits out its own time: keep that short, and check from
	// the record that the lookup did reach the engine and was refused
	// there by the policy (not dropped before reaching the engine).
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	if a, err := r.tnet.LookupContextHost(ctx, "edge.cdn.example"); err == nil {
		t.Fatalf("reconnecting: a policy name resolved: %v", a)
	}
	cancel()
	if rec := last(t, r.e, m.seq, "edge.cdn.example"); rec.Via != "" || rec.Error != "no tunnel could ask" || rec.Verdict.PolicyName != "loose" {
		t.Fatalf("reconnecting lookup: %+v", rec)
	}
	noDirect("reconnecting", m, "198.51.100.3:443", "edge.cdn.example")

	// 4. Leak protection holds while waiting: DNS over TLS and IPv6 are
	// refused by the policy's rules, not held.
	m = now()
	if _, err := r.get(t, "198.51.100.1:853"); err == nil {
		t.Fatal("DoT let through")
	}
	if rec := last(t, r.e, m.seq, "198.51.100.1:853"); rec.Verdict.Rule != "leak:dot" {
		t.Fatalf("DoT: %+v", rec)
	}
	if rt := r.e.plan(decide.Flow{Dst: mustAddr("2001:db8::1"), Network: "tcp", Port: 443, Names: []string{"edge.cdn.example"}}); rt.via != "block" || rt.v.Rule != "leak:ipv6" {
		t.Fatalf("IPv6: %+v", rt)
	}
	noDirect("leak protection", m, "198.51.100.1:853")

	// 5. The wait is over and the tunnel still fails: it has failed, and
	// with the kill switch off the policy falls back to direct as
	// configured.
	r.e.SetWaiting(map[string]time.Time{"tokyo": time.Now().Add(-time.Second)})
	if got, _ := r.get(t, "198.51.100.4:443"); got != "direct:198.51.100.4:443" {
		t.Fatalf("after the wait, kill switch off: %q", got)
	}
}

// settle waits until a step that began at since (newest) and dns (the
// engine's lookup count then) is fully written down: a record after
// since for each key (a destination or a lookup name, as for last),
// and a record for every lookup the engine took on since then. Each
// lookup the engine takes on writes exactly one record, once its way
// out (if any) has been tried, so after settle a lookup that went out
// directly shows in Records and in what the world was asked.
func settle(t *testing.T, e *Engine, since, dns uint64, keys ...string) {
	t.Helper()
	for _, k := range keys {
		last(t, e, since, k)
	}
	// A lookup may try a tunnel and then directly, up to 5 s each.
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n uint64
		for _, rec := range e.Records() {
			if rec.seq > since && rec.Lookup {
				n++
			}
		}
		took := e.dns.Load() - dns
		if n >= took {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d lookups after #%d have no record", took-n, took, since)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
