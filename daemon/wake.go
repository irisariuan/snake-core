package daemon

import (
	"context"
	"time"
)

// WatchSleep calls woke after the machine has been asleep.
//
// It needs nothing from the operating system: the clock Go measures
// durations with stands still while the machine sleeps (macOS, Linux),
// and the wall clock does not. When the wall clock has moved further
// than the measuring clock between two looks, the machine slept for
// the difference. (A wall clock set forward by hand looks the same;
// refreshing the tunnels then does no harm.)
func WatchSleep(ctx context.Context, every, least time.Duration, woke func(slept time.Duration)) {
	prev := time.Now()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		if gap := sleptBetween(prev, now); gap >= least {
			woke(gap)
		}
		prev = now
	}
}

// sleptBetween: wall-clock time minus measured time between two readings.
func sleptBetween(prev, now time.Time) time.Duration {
	wall := now.Round(0).Sub(prev.Round(0)) // Round(0) drops the measuring clock
	return wall - now.Sub(prev)
}
