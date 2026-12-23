package rdns

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	// foundLife is how long the names of an address, or that it has none,
	// are taken as they are; failedLife the same after a lookup that nobody
	// answered.
	foundLife  = time.Hour
	failedLife = time.Minute
	// maxAddrs bounds the addresses remembered, maxRunning the lookups at
	// the same time, as a program that talks to many addresses (file
	// sharing) would start hundreds. maxWaiting more wait for their turn.
	maxAddrs   = 8192
	maxRunning = 32
	maxWaiting = 1024
)

// Cache remembers the names of addresses. The zero value is ready.
type Cache struct {
	mu      sync.Mutex
	m       map[netip.Addr]entry
	running map[netip.Addr]chan struct{} // closed at the end
	turns   chan struct{}                // one for each lookup that runs
}

type entry struct {
	names []string
	until time.Time
}

// Known returns the names of an address found before, without asking.
func (c *Cache) Known(a netip.Addr) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[a.Unmap()].names
}

// Names returns the names of an address. What is not known, or is old, is
// looked up; ctx bounds only the wait for it. When that takes too long or
// fails, or too many lookups wait, it is the names found before, if any: a
// connection that is opened again does not leave its tunnel because a
// resolver is slow.
func (c *Cache) Names(ctx context.Context, a netip.Addr, lookup func(context.Context) ([]string, error)) []string {
	a = a.Unmap()
	c.mu.Lock()
	if e, ok := c.m[a]; ok && time.Now().Before(e.until) {
		c.mu.Unlock()
		return e.names
	}
	done := c.running[a]
	if done == nil {
		if len(c.running) >= maxRunning+maxWaiting {
			defer c.mu.Unlock()
			return c.m[a].names
		}
		if c.running == nil {
			c.running = map[netip.Addr]chan struct{}{}
			c.turns = make(chan struct{}, maxRunning)
		}
		done = make(chan struct{})
		c.running[a] = done
		go func() {
			defer close(done)
			select {
			case c.turns <- struct{}{}:
				defer func() { <-c.turns }()
			case <-time.After(lookupTime):
				c.keep(a, nil, ErrNoWay)
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), lookupTime)
			defer cancel()
			names, err := lookup(ctx)
			c.keep(a, names, err)
		}()
	}
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return c.Known(a)
}

// keep ends the lookup of an address.
func (c *Cache) keep(a netip.Addr, names []string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.running, a)
	if errors.Is(err, ErrNoWay) || errors.Is(err, errSkipped) {
		return
	}
	now := time.Now()
	e := entry{names, now.Add(foundLife)}
	if err != nil {
		e = entry{c.m[a].names, now.Add(failedLife)}
	}
	if _, had := c.m[a]; !had && len(c.m) >= maxAddrs {
		c.trim(now)
	}
	if c.m == nil {
		c.m = map[netip.Addr]entry{}
	}
	c.m[a] = e
}

// trim makes room: old entries go first, then those without a name, then
// any. c.mu is held.
func (c *Cache) trim(now time.Time) {
	for _, may := range []func(entry) bool{
		func(e entry) bool { return now.After(e.until) },
		func(e entry) bool { return len(e.names) == 0 },
		func(entry) bool { return true },
	} {
		for a, e := range c.m {
			if len(c.m) < maxAddrs*3/4 {
				return
			}
			if may(e) {
				delete(c.m, a)
			}
		}
	}
}
