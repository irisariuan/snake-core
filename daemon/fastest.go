package daemon

import (
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/choose"
	"github.com/irisariuan/snake-core/shared/config"
)

// The fastest tunnel: a policy may leave the order of its tunnels to how
// fast they answer (config.SelectLatency), as on the router. The router
// can also compare download speeds; a computer or phone does not, as that
// costs megabytes on whatever network it is on.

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
}

// pickLocked chooses for one policy among tunnels, the usable ones in the
// policy's order; short says that others of its tunnels are not usable now.
// d.mu is held.
func (d *Daemon) pickLocked(policy int, tunnels []string, short bool, now time.Time) pick {
	cur := d.picks[policy]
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
		}
	}
	next, costs := choose.Next(ts, curAt, cur.since, choose.Rules{By: choose.Latency, Margin: switchMargin, Stay: switchHold}, now)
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
		return pick{id: tunnels[next]}
	}
	return pick{tunnels[next], now}
}

// picksLocked chooses for every policy that leaves it to Snake, and
// returns the tunnels to try first by policy. d.mu is held.
func (d *Daemon) picksLocked(now time.Time) map[int]string {
	picks, first := map[int]pick{}, map[int]string{}
	for _, own := range d.cfg.Policies {
		if own.Selection != config.SelectLatency {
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
		c := d.pickLocked(p.ID, usable, short, now)
		if c.id == "" {
			continue
		}
		picks[p.ID], first[p.ID] = c, c.id
		if c.id != was.id {
			d.logf("policy %d: tunnel %s answers fastest", p.ID, c.id)
		}
	}
	d.picks = picks
	return first
}
