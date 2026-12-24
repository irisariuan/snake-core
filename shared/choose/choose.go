// Package choose picks which of its tunnels a policy uses: the first usable
// one in the policy's order, or the one that measures best. The program
// says which tunnels are usable and what it measured.
package choose

import (
	"math"
	"time"
)

// How a policy chooses (Rules.By).
const (
	Priority = "priority" // the order of the tunnels
	Latency  = "latency"  // the lowest round trip, weighed by loss
	Speed    = "speed"    // the highest download speed
	Balanced = "balanced" // latency, loss and speed together
)

// Tunnel is one of the policy's tunnels, as it is now.
type Tunnel struct {
	Usable bool
	// UsableSince: zero is not known, which counts as just now.
	UsableSince time.Time
	RTT         float64 // round trip, milliseconds; 0: not measured
	Loss        float64 // share of lost probes, 0 to 1
	Mbps        float64 // download speed; 0: not measured
}

// Rules are when to leave a tunnel that works.
type Rules struct {
	By string // Priority ("" too), Latency, Speed or Balanced
	// Back: by priority, return to an earlier tunnel that is usable again.
	Back bool
	// Hold is how long the other tunnel must have been usable.
	Hold time.Duration
	// Margin is how much better, in percent, it must measure, and Stay the
	// least time on a tunnel before it is left for a better one.
	Margin int
	Stay   time.Duration
}

// Held reports whether t has been usable for d.
func Held(t Tunnel, d time.Duration, now time.Time) bool {
	return d <= 0 || !t.UsableSince.IsZero() && now.Sub(t.UsableSince) >= d
}

// Next is the tunnel to use, by its place in tunnels, which are in the
// policy's order; -1: none is usable. cur is the one in use since since
// (-1: none, or no longer one of them). costs has what each measured by
// the rules (Costs); nil by priority.
//
// One that is no longer usable is left at once. While nothing is measured,
// or only the one in use is not, the order counts and the one in use stays.
func Next(tunnels []Tunnel, cur int, since time.Time, r Rules, now time.Time) (next int, costs []float64) {
	first := -1
	for i, t := range tunnels {
		if t.Usable {
			first = i
			break
		}
	}
	left := cur < 0 || !tunnels[cur].Usable
	switch r.By {
	case Latency, Speed, Balanced:
	default:
		if left || first < cur && r.Back && Held(tunnels[first], r.Hold, now) {
			return first, nil
		}
		return cur, nil
	}
	costs = Costs(r.By, tunnels)
	best := Best(costs)
	switch {
	case left && best < 0:
		return first, costs
	case left:
		return best, costs
	case best < 0 || best == cur || costs[cur] == 0:
		return cur, costs // nothing to compare
	}
	better := costs[best] <= costs[cur]*(1-float64(r.Margin)/100)
	settled := since.IsZero() || now.Sub(since) >= r.Stay
	if better && settled && Held(tunnels[best], r.Hold, now) {
		return best, costs
	}
	return cur, costs
}

// Best is the place of the lowest cost, the first of equal ones; -1: there
// is none.
func Best(costs []float64) int {
	best := -1
	for i, c := range costs {
		if c > 0 && (best < 0 || c < costs[best]) {
			best = i
		}
	}
	return best
}

// Costs is what each usable tunnel measures, lower is better; 0: it is not
// usable or not measured.
//
//   - Latency: the round trip, divided by the share of probes that arrive.
//   - Speed: the inverse of the download speed.
//   - Balanced: both, relative to the best usable tunnel, multiplied. One
//     whose speed was not measured yet counts as the fastest.
func Costs(by string, tunnels []Tunnel) []float64 {
	out := make([]float64, len(tunnels))
	latency := func(t Tunnel) float64 {
		if t.RTT <= 0 {
			return 0
		}
		return t.RTT / (1 - math.Min(t.Loss, 0.9))
	}
	least, most := 0.0, 0.0
	for _, t := range tunnels {
		if !t.Usable {
			continue
		}
		if l := latency(t); l > 0 && (least == 0 || l < least) {
			least = l
		}
		most = math.Max(most, t.Mbps)
	}
	for i, t := range tunnels {
		if !t.Usable {
			continue
		}
		switch by {
		case Latency:
			out[i] = latency(t)
		case Speed:
			if t.Mbps > 0 {
				out[i] = 1 / t.Mbps
			}
		case Balanced:
			if out[i] = latency(t) / least; least == 0 {
				out[i] = 0
			} else if t.Mbps > 0 {
				out[i] *= most / t.Mbps
			}
		}
	}
	return out
}
