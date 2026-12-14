package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

// A direct path is a second way to a router policy's far server: a
// snakey session this device holds with that server itself, on a pass
// the router asked for (the person's flow: the app asks the router, the
// router hands back a one-time token, the app connects to the server).
// It is raced against the usual way through the router and the faster
// one is kept (the person's choice "Race both, keep the faster").
//
// A TCP connection is opened both ways at once; the first to connect is
// used and the other closed. A UDP conversation cannot be raced (there
// is no answer to wait for), so it takes the way whose TCP connections
// have connected faster lately, and the router's way until both have
// been measured.

// raceName is a direct path's name in the statistics: its own when it
// has one (RaceName), else def.
func raceName(t Tunnel, def string) string {
	if n, ok := t.(interface{ RaceName() string }); ok {
		return n.RaceName()
	}
	return def
}

// raceStats keeps how fast each way connected lately, per direct path.
type raceStats struct {
	mu sync.Mutex
	m  map[string]*raceStat
}

type raceStat struct {
	router, direct time.Duration // smoothed connect times, 0 = unknown
	wins           [2]int        // router, direct
}

func (s *raceStats) note(name string, direct bool, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*raceStat{}
	}
	st := s.m[name]
	if st == nil {
		st = &raceStat{}
		s.m[name] = st
	}
	p := &st.router
	if direct {
		p = &st.direct
		st.wins[1]++
	} else {
		st.wins[0]++
	}
	if *p == 0 {
		*p = d
	} else {
		*p = (*p*3 + d) / 4
	}
}

// slower notes that a way lost a race (it was at least this slow).
func (s *raceStats) slower(name string, direct bool, atLeast time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.m[name]
	if st == nil {
		return
	}
	p := &st.router
	if direct {
		p = &st.direct
	}
	if *p < atLeast {
		*p = (*p*3 + atLeast) / 4
	}
}

// preferDirect: has the direct way connected faster lately?
func (s *raceStats) preferDirect(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.m[name]
	return st != nil && st.direct > 0 && st.router > 0 && st.direct < st.router
}

// RaceStat is how a direct path fared against the router's way.
type RaceStat struct {
	RouterMS   int64 `json:"router_ms,omitempty"`
	DirectMS   int64 `json:"direct_ms,omitempty"`
	RouterWins int   `json:"router_wins"`
	DirectWins int   `json:"direct_wins"`
}

// RaceStats lists the races per direct path name.
func (e *Engine) RaceStats() map[string]RaceStat {
	e.races.mu.Lock()
	defer e.races.mu.Unlock()
	out := map[string]RaceStat{}
	for n, st := range e.races.m {
		out[n] = RaceStat{RouterMS: st.router.Milliseconds(), DirectMS: st.direct.Milliseconds(), RouterWins: st.wins[0], DirectWins: st.wins[1]}
	}
	return out
}

type dialResult struct {
	c      net.Conn
	via    string
	err    error
	direct bool
	took   time.Duration
}

// race opens a TCP connection both ways and keeps the first.
func (e *Engine) race(ctx context.Context, name, via string, viaRouter func(context.Context) (net.Conn, string, error), direct Tunnel, dst netip.AddrPort) (net.Conn, string, bool, error) {
	// The loser is not cancelled: it runs to its own timeout, so how
	// slow it was is known, then it is closed.
	start := time.Now()
	ch := make(chan dialResult, 2)
	go func() {
		c, via, err := viaRouter(ctx)
		ch <- dialResult{c: c, via: via, err: err, took: time.Since(start)}
	}()
	go func() {
		dctx, dcancel := context.WithTimeout(ctx, e.DialTimeout)
		defer dcancel()
		c, err := direct.DialContext(dctx, "tcp", dst.String())
		ch <- dialResult{c: c, via: via, err: err, direct: true, took: time.Since(start)}
	}()
	first := <-ch
	if first.err == nil {
		e.races.note(name, first.direct, first.took)
		// Close the loser when it arrives, and note it was slower.
		go func() {
			r := <-ch
			if r.c != nil {
				r.c.Close()
			}
			// Failing counts as at least that slow.
			e.races.slower(name, r.direct, r.took)
		}()
		return first.c, first.via, first.direct, nil
	}
	second := <-ch
	if second.err == nil {
		e.races.note(name, second.direct, second.took)
		return second.c, second.via, second.direct, nil
	}
	// Both failed: the router's way's error says more.
	if first.direct {
		return nil, second.via, false, second.err
	}
	return nil, first.via, false, first.err
}
