package daemon

import (
	"slices"
	"time"

	"github.com/irisariuan/snake-core/config"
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
// policy's order. d.mu is held.
func (d *Daemon) pickLocked(policy int, tunnels []string, now time.Time) pick {
	cur := d.picks[policy]
	curAt := slices.Index(tunnels, cur.id)
	best, all := -1, true
	rtt := make([]float64, len(tunnels))
	for i, id := range tunnels {
		h := d.healthOfLocked(id, d.tunnels[id])
		if h.Checked.IsZero() || h.stale {
			all = false
			continue
		}
		if h.fails == 0 {
			rtt[i] = h.RTTMs // 0: it leads to no server a check asks
		}
		if rtt[i] > 0 && (best < 0 || rtt[i] < rtt[best]) {
			best = i
		}
	}
	switch {
	case curAt < 0 && !all:
		// The first choice waits for every tunnel's first check: it is
		// not left again soon.
		return pick{}
	case curAt < 0 && best < 0:
		return pick{}
	case curAt < 0:
		return pick{tunnels[best], now}
	case best < 0 || best == curAt || rtt[curAt] == 0:
		return cur // nothing to compare
	case rtt[best] <= rtt[curAt]*(1-switchMargin/100.0) && now.Sub(cur.since) >= switchHold:
		return pick{tunnels[best], now}
	}
	return cur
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
		var usable []string
		for _, id := range p.Tunnels {
			t, ok := d.tunnels[id]
			if !ok {
				continue
			}
			h := d.healthOfLocked(id, t)
			if h.Down || p.Country != "" && h.Country != "" && h.Country != p.Country {
				continue
			}
			usable = append(usable, id)
		}
		if len(usable) == 0 {
			continue
		}
		was := d.picks[p.ID]
		c := d.pickLocked(p.ID, usable, now)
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
