package daemon

import (
	"context"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/speedtest"
)

// Download speeds, for the policies that choose their tunnel by them
// (config.SelectSpeed, SelectBalanced), as on the router.
//
// A test costs megabytes, so it is only done for tunnels of such policies
// that are not alone, one at a time, only when something was used since the
// last one, and never on a network where data costs (Daemon.Metered).

var (
	// speedEvery is how long a speed counts; speedAgain the least time
	// between two tests of a tunnel, also after a failed one, a new
	// session or a change of the network.
	speedEvery = time.Hour
	speedAgain = 10 * time.Minute
	// speedURL is what is downloaded (replaced in tests).
	speedURL = speedtest.URL
)

// metered: tests are not allowed on this network.
func (d *Daemon) metered() bool { return d.Metered != nil && d.Metered() }

// speedDueLocked says whether the tunnel's speed is to be measured now.
// d.mu is held.
func (d *Daemon) speedDueLocked(id string, h TunnelHealth, any, now time.Time) bool {
	if !h.OK || h.fails > 0 || h.stale {
		return false
	}
	since, tried := time.Duration(0), d.speedTried[id]
	if !tried.IsZero() {
		if since = now.Sub(tried); since < speedAgain || !any.After(tried) {
			return false
		}
	}
	return !any.IsZero() && (h.SpeedChecked.IsZero() || h.speedOld || h.SpeedError != "" || since >= speedEvery)
}

// testSpeeds measures those of the tunnels that are due, in the background
// and one after the other, so that they do not share the line. d.mu is held.
func (d *Daemon) testSpeedsLocked(ctx context.Context, needs map[string]healthNeed) {
	if d.speedStop != nil || d.metered() {
		return
	}
	now := time.Now()
	var ids []string
	for id, n := range needs {
		tun, ok := d.tunnels[id]
		if ok && n.speed && d.speedDueLocked(id, d.healthOfLocked(id, tun), d.eng.TunnelUse(id).Any, now) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	slices.Sort(ids)
	ctx, d.speedStop = context.WithCancel(ctx)
	go func() {
		for _, id := range ids {
			d.testSpeed(ctx, id)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		d.speedStop()
		d.speedStop = nil
	}()
}

// stopSpeedLocked gives up the tests on their way: the network changed, or
// costs. d.mu is held.
func (d *Daemon) stopSpeedLocked() {
	if d.speedStop != nil {
		d.speedStop()
	}
}

// MeteredChanged is to be called when Metered answers something else.
func (d *Daemon) MeteredChanged() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.metered() {
		d.stopSpeedLocked()
	}
	d.kickHealth()
}

// testSpeed measures one tunnel, through it, and keeps what it found.
func (d *Daemon) testSpeed(ctx context.Context, id string) {
	_, paused := d.eng.Paused()
	d.mu.Lock()
	tun, ok := d.tunnels[id]
	if !ok || d.closed || d.offline || paused || ctx.Err() != nil {
		d.mu.Unlock()
		return
	}
	if d.speedTried == nil {
		d.speedTried = map[string]time.Time{}
	}
	d.speedTried[id] = time.Now()
	d.mu.Unlock()
	mbps, err := speedtest.Measure(ctx, tunnelDial(tun), speedURL, "snake")
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || d.closed || d.tunnels[id] != tun {
		return // not the tunnel's fault, or not the tunnel any more
	}
	h := d.healthOfLocked(id, tun)
	h.SpeedChecked, h.speedOld, h.SpeedError = time.Now(), false, ""
	if err != nil {
		h.SpeedError = err.Error()
		d.logf("tunnel %s: its speed could not be measured: %v", id, err)
	} else {
		h.Mbps = mbps
		d.logf("tunnel %s: downloads %.1f Mbit/s", id, mbps)
	}
	d.health[id] = healthOf{tun, h}
	d.sendHealthLocked()
}
