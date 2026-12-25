package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/decide"
)

// Health is what the checks of a tunnel found (daemon/health.go).
type Health struct {
	// Of is the tunnel that was checked: another one opened since under
	// the same id starts afresh.
	Of Tunnel
	// Down: nothing answers through it. Connections try it after the
	// other tunnels of their policy, never instead of one: a check can
	// be wrong.
	Down bool
	// Dead: the last checks in a row found nothing, also of a tunnel that
	// never answered and is not Down for that: it may be fine and lead to
	// its server's network alone.
	Dead bool
	// Country is where its connections come out ("" not known).
	Country string
}

// SetHealth gives the health of the tunnels that are checked, by id, and
// the tunnels to try first of the policies that do not go by their order,
// by policy.
func (e *Engine) SetHealth(m map[string]Health, first map[int]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.health, e.first = m, first
}

func (e *Engine) healthLocked(id string, t Tunnel) Health {
	if h := e.health[id]; h.Of == t {
		return h
	}
	return Health{}
}

// wrongCountry says why a tunnel is not for a policy that wants to come
// out in a certain country, or "". One whose country is not known yet is
// taken. e.mu is held.
func (e *Engine) wrongCountryLocked(v decide.Verdict, id string, t Tunnel) string {
	if v.Country == "" || id == v.ViaTunnel {
		return ""
	}
	if c := e.healthLocked(id, t).Country; c != "" && !strings.EqualFold(c, v.Country) {
		return "comes out in " + c + ", not in " + v.Country
	}
	return ""
}

// orderLocked puts the policy's fastest tunnel first (SetHealth), and those
// nothing answers through behind the others. A saved router's tunnel keeps
// its place: it may lead to that router's network alone. e.mu is held.
func (e *Engine) orderLocked(v decide.Verdict, tuns []namedTunnel) {
	first := e.first[v.Policy]
	if first == "" && len(e.health) == 0 {
		return
	}
	place := func(nt namedTunnel) int {
		switch {
		case v.ViaTunnel != "" && nt.id == v.ViaTunnel:
			return 0
		case e.healthLocked(nt.id, nt.t).Down:
			return 3
		case nt.id == first:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(tuns, func(a, b namedTunnel) int { return place(a) - place(b) })
}

// Use is when a tunnel was last asked to carry a connection, when that
// last got no answer in time, and when any tunnel was asked, or would have
// been but for its country.
type Use struct{ Last, Failed, Any time.Time }

// TunnelUse tells when the tunnel id was used lately.
func (e *Engine) TunnelUse(id string) Use {
	e.useMu.Lock()
	defer e.useMu.Unlock()
	u := e.use[id]
	u.Any = e.lastUse
	return u
}

// noteWanted: a connection would have used a tunnel that was left out. It
// counts as use of any, so what left it out is looked at again.
func (e *Engine) noteWanted() {
	e.useMu.Lock()
	e.lastUse = time.Now()
	e.useMu.Unlock()
}

func (e *Engine) noteUse(id string, err error) {
	now := time.Now()
	e.useMu.Lock()
	defer e.useMu.Unlock()
	if e.use == nil {
		e.use = map[string]Use{}
	}
	u := e.use[id]
	u.Last, e.lastUse = now, now
	if errors.Is(err, context.DeadlineExceeded) {
		u.Failed = now
	}
	e.use[id] = u
}

// allDead reports whether nothing answers through any of tuns, by the
// checks.
func (e *Engine) allDead(tuns []namedTunnel) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, t := range tuns {
		if h := e.health[t.id]; !h.Dead || h.Of != t.t {
			return false
		}
	}
	return true
}
