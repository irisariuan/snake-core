package daemon

import (
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/choose"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/speedtest"
)

// The fastest tunnel: a policy may leave the order of its tunnels to how
// fast they answer (config.SelectLatency), how fast downloads are
// (config.SelectSpeed, see speed.go) or both (config.SelectBalanced), as on
// the router.

const (
	// switchMargin is how much faster, in percent, another tunnel must
	// be before a working one is left, and switchHold the least time
	// between two such switches: new connections then come out
	// elsewhere, which sites notice. Both as on the router.
	switchMargin = 20
	switchHold   = 15 * time.Minute
)

// pick is the tunnel an automatic policy tries first.
type pick struct {
	id    string
	since time.Time
	by    string // what it went by (basisLocked)
}

// basisLocked is what a policy with this Selection goes by now: how fast its
// tunnels answer until their speeds are known, also where they cannot be
// measured. d.mu is held.
func (d *Daemon) basisLocked(policy int, by string, tunnels []string) string {
	if by == config.SelectLatency {
		return by
	}
	known, all := false, true
	for _, id := range tunnels {
		h := d.healthOfLocked(id, d.tunnels[id])
		known = known || h.Mbps > 0
		// Only one that answers is measured.
		all = all && (!h.OK || !h.SpeedChecked.IsZero())
	}
	// One that connected anew has no speed yet: the others' still count.
	if known && (all || d.metered() || d.picks[policy].by == by) {
		return by
	}
	return config.SelectLatency
}

// pickLocked chooses for one policy among tunnels, the usable ones in the
// policy's order, by config.Policy.Selection; short says that others of its
// tunnels are not usable now. d.mu is held.
func (d *Daemon) pickLocked(policy int, by string, tunnels []string, short bool, now time.Time) pick {
	cur := d.picks[policy]
	by = d.basisLocked(policy, by, tunnels)
	if cur.by != by {
		cur = pick{} // the person changed how it chooses, or speeds came in
	}
	curAt := slices.Index(tunnels, cur.id)
	all := true
	ts := make([]choose.Tunnel, len(tunnels))
	for i, id := range tunnels {
		h := d.healthOfLocked(id, d.tunnels[id])
		ts[i].Usable = true
		if h.Checked.IsZero() || h.stale {
			all = false
			continue
		}
		if h.fails == 0 {
			ts[i].RTT = h.RTTMs // 0: it leads to no server a check asks
			ts[i].Mbps = h.Mbps // 0: not measured
			if h.Mbps == 0 && (i != curAt || h.SpeedError != "") {
				ts[i].Mbps = speedtest.Slowest // never the fastest unseen
			}
		}
	}
	next, costs := choose.Next(ts, curAt, cur.since, choose.Rules{By: by, Margin: switchMargin, Stay: switchHold}, now)
	switch {
	case next == curAt:
		return cur
	case curAt < 0 && (!all || choose.Best(costs) < 0):
		// The first choice waits for every tunnel's first check: it is
		// not left again soon.
		return pick{}
	case curAt < 0 && short:
		// Whichever is left: a faster one may come back any moment, and
		// need not wait out switchHold.
		return pick{id: tunnels[next], by: by}
	case by != config.SelectLatency && d.healthOfLocked(tunnels[next], d.tunnels[tunnels[next]]).speedOld:
		// By a speed from another network: left as soon as it is known here.
		return pick{id: tunnels[next], by: by}
	}
	return pick{tunnels[next], now, by}
}

// picksLocked chooses for every policy that leaves it to Snake, and
// returns the tunnels to try first by policy. d.mu is held.
func (d *Daemon) picksLocked(now time.Time) map[int]string {
	picks, first := map[int]pick{}, map[int]string{}
	for _, own := range d.cfg.Policies {
		if !own.Measured() {
			continue
		}
		p := d.cfg.Effective(own)
		was := d.picks[p.ID]
		var usable []string
		short := false
		for _, id := range p.Tunnels {
			t, ok := d.tunnels[id]
			var h TunnelHealth
			if ok {
				h = d.healthOfLocked(id, t)
			}
			// One that never answered is not Down, as it may lead to its
			// server's own network alone. It is not the fastest either.
			if !ok || h.Down || h.fails >= healthFails {
				short = true
				continue
			}
			if p.Country != "" && h.Country != "" && h.Country != p.Country {
				continue
			}
			usable = append(usable, id)
		}
		if len(usable) == 0 {
			// A short outage, or a changed setting has them all start
			// anew: the choice stands for when they are back.
			if slices.Contains(p.Tunnels, was.id) {
				picks[p.ID], first[p.ID] = was, was.id
			}
			continue
		}
		c := d.pickLocked(p.ID, own.Selection, usable, short, now)
		if c.id == "" {
			continue
		}
		picks[p.ID], first[p.ID] = c, c.id
		if c.id != was.id {
			if c.by != config.SelectLatency {
				d.logf("policy %d: tunnel %s is the fastest", p.ID, c.id)
			} else {
				d.logf("policy %d: tunnel %s answers fastest", p.ID, c.id)
			}
		}
	}
	d.picks = picks
	return first
}
