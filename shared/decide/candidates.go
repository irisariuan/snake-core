package decide

import (
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Candidate is a policy that counts for an app's (or on a router, a device's)
// connections. It is only read, so it can be kept as long as its Engine.
type Candidate struct {
	// ID is the policy's.
	ID    int
	p     *policy
	dests []*ruleset.Rules
	plain bool
}

// Candidates lists the policies that count for the app at a place, in the order
// in which they decide. It is for a program that something else decides beside,
// as a router's firewall does: it asks each what it Takes, up to the first that
// does. All others use Decide, which also knows what a policy does with a
// connection (its action at the place, leak protection, lookups).
func (e *Engine) Candidates(app config.App, at string) (out []Candidate) {
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) {
			continue
		}
		if dests, plain := p.dests(app, nil); len(dests) > 0 && p.isAbout(Flow{App: app, At: at}) {
			out = append(out, Candidate{p.p.ID, p, dests, plain})
		}
	}
	return out
}

// Takes says whether the policy takes the flow or refuses it, and by which rule
// ("app" when it takes all of the app). f.App is the one it is a candidate for.
func (c Candidate) Takes(f Flow) ruleset.Answer { return c.p.takes(c.dests, c.plain, f) }
