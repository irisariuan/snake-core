package daemon

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/speedtest"
)

// Download speeds, for the policies that choose their tunnel by them
// (config.SelectSpeed, SelectBalanced), as on the router.
//
// A test costs megabytes, so it is only done for tunnels of such policies
// that are not alone, one at a time, only when one of such a policy's tunnels
// was used since the last one (by whichever policy), and never on a network where data costs (Daemon.Metered).

var (
	// speedEvery is how long a speed counts; speedAgain the least time
	// between two tests of a tunnel, also after one that failed or was
	// given up (it cost data too), a new session or a change of the network.
	speedEvery = time.Hour
	speedAgain = 10 * time.Minute
	// speedURL is what is downloaded (replaced in tests).
	speedURL = speedtest.URL
)

// metered: tests are not allowed on this network.
func (d *Daemon) metered() bool { return d.Metered != nil && d.Metered() }

// speedUseLocked is when a tunnel of a policy that needs to know this one's
// speed was last used; zero: never, or the policy leaves this one out for its
// country. d.mu is held.
func (d *Daemon) speedUseLocked(h TunnelHealth, needs []speedNeed) (last time.Time) {
	for _, n := range needs {
		if n.country != "" && h.Country != "" && h.Country != n.country {
			continue
		}
		for _, id := range n.tunnels {
			if u := d.eng.TunnelUse(id).Last; u.After(last) {
				last = u
			}
		}
	}
	return last
}

// speedDueLocked says whether the tunnel's speed is to be measured now; used
// is from speedUseLocked. d.mu is held.
func (d *Daemon) speedDueLocked(id string, h TunnelHealth, used, now time.Time) bool {
	if !h.OK || h.fails > 0 || h.stale {
		return false
	}
	since, tried := time.Duration(0), d.speedTried[id]
	if !tried.IsZero() {
		if since = now.Sub(tried); since < speedAgain || !used.After(tried) {
			return false
		}
	}
	return !used.IsZero() && (h.SpeedChecked.IsZero() || h.speedOld || h.SpeedError != "" || since >= speedEvery)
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
		if !ok || len(n.speeds) == 0 {
			continue
		}
		h := d.healthOfLocked(id, tun)
		if d.speedDueLocked(id, h, d.speedUseLocked(h, n.speeds), now) {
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

// freeChoiceLocked: the tunnel's speed is known on this network, where only
// another one's was. The policies that compared it need not wait to change.
// d.mu is held.
func (d *Daemon) freeChoiceLocked(id string) {
	for _, p := range d.cfg.Policies {
		c, ok := d.picks[p.ID]
		if ok && c.by != config.SelectLatency && slices.ContainsFunc(d.cfg.Ways(p), func(w config.Policy) bool { return slices.Contains(w.Tunnels, id) }) {
			c.since = time.Time{}
			d.picks[p.ID] = c
		}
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

// ownLookup makes a name lookup that got no answer count as a download that
// got none: here the tunnel carries the lookup too, so it is the tunnel's
// fault. speedtest.Measure leaves failed lookups out, as the router's do not
// go through the tunnel.
func ownLookup(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsTimeout {
			return nil, context.DeadlineExceeded
		}
		return c, err
	}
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
	mbps, err := speedtest.Measure(ctx, ownLookup(tunnelDial(tun)), speedURL, "snake")
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil || d.closed || d.tunnels[id] != tun {
		return // not the tunnel's fault, or not the tunnel any more
	}
	h := d.healthOfLocked(id, tun)
	if h.speedOld {
		d.freeChoiceLocked(id)
	}
	h.SpeedChecked, h.speedOld, h.SpeedError = time.Now(), false, ""
	if err != nil {
		h.SpeedError = err.Error()
		d.logf("tunnel %s: its speed could not be measured: %v", id, err)
	} else {
		h.Mbps = mbps
		d.logf("tunnel %s: downloads %.3g Mbit/s", id, mbps)
	}
	d.health[id] = healthOf{tun, h}
	d.sendHealthLocked()
}
