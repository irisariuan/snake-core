package daemon

import (
	"context"
	"testing"
	"time"
)

func TestNoWakeWhileAwake(t *testing.T) {
	a := time.Now()
	time.Sleep(20 * time.Millisecond)
	if got := sleptBetween(a, time.Now()); got > 5*time.Millisecond || got < -5*time.Millisecond {
		t.Errorf("awake the whole time, got %v asleep", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	WatchSleep(ctx, 10*time.Millisecond, 50*time.Millisecond, func(d time.Duration) {
		t.Errorf("reported %v asleep on a machine that did not sleep", d)
	})
}
