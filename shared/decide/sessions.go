package decide

import (
	"net/netip"
	"slices"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// What the rules of one policy do is in package ruleset, which is
// meant for the router too.
type (
	// Sessions is what if:, route: and drop[...]: rules remember.
	Sessions = ruleset.Sessions
	// Conn is an open connection.
	Conn = ruleset.Conn
	// SavedSession is a session that never expires (ttl=-1), as it is kept
	// over a restart.
	SavedSession = ruleset.SavedSession
	// Prefixes is a set of address ranges that is fast to search.
	Prefixes = ruleset.Prefixes
	// ASNPrefixes returns the ranges an autonomous system announces (nil
	// when not known yet).
	ASNPrefixes = ruleset.ASNPrefixes
)

// NewSessions makes an empty Sessions.
func NewSessions() *Sessions { return ruleset.NewSessions() }

// NewPrefixes makes the set of an autonomous system's announced ranges
// (nil: nothing is left of them).
func NewPrefixes(all []netip.Prefix) *Prefixes { return ruleset.NewPrefixes(all) }

// Prune ends the sessions of rules that are no longer in the
// configuration: of removed policies, and of rules removed or changed.
// Those of policies that are switched off, or that the profile in use
// does not run, stay, and so do those of rules that are not used while
// their policy takes all traffic. Call it after a new configuration is in use.
func Prune(s *Sessions, c *config.Config) {
	s.Prune(func(id int) map[string]bool {
		i := slices.IndexFunc(c.Policies, func(p config.Policy) bool { return p.ID == id })
		if i < 0 {
			return nil
		}
		return stepTexts(c, c.Policies[i])
	})
}

// stepTexts are the texts of a policy's if:, route: and drop[...]:
// rules. Site rules for single apps cannot be of these kinds.
func stepTexts(c *config.Config, p config.Policy) map[string]bool {
	if p = c.Effective(p); config.IsHiss(p.Domains) {
		rules, _ := compileHiss(c, p, nil)
		return rules.Texts()
	}
	domains, _, _ := c.SavedRules(p)
	domains, _, _ = config.SplitAppSites(domains)
	return ruleset.Compile("", domains, nil, nil, nil).Texts()
}

// Check compiles all that New and Prune do of c and keeps nothing. A rule
// that makes them panic does so here, before c is saved or used.
func Check(c *config.Config, asn ASNPrefixes) {
	New(c, asn)
	for _, p := range c.Policies {
		// What New leaves out and Prune does not: policies that are off,
		// and the saved rules of those that take all traffic.
		if !c.MayRun(p) || c.Effective(p).AllTraffic {
			checkSteps(c, p)
		}
	}
}

var checkSteps = stepTexts // replaced in tests

// Looked applies the rules for a name that app looked up: names is the
// name and its CNAME chain, addrs what they led to, at the place as
// Flow.At. Which app of this computer asked does not matter: on most
// systems a service asks for all of them. A device of its server is its
// own app, and policies that are not for the one who asked stay out.
// unplaced and killOnly: as in Flow.
func (e *Engine) Looked(s *Sessions, app config.App, at string, unplaced bool, names []string, addrs []netip.Addr, killOnly, again bool) {
	if len(addrs) == 0 {
		return
	}
	device := app.Device
	prof, _ := e.cfg.ProfileAt(at)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.counts(prof, Flow{At: at, Unplaced: unplaced}) || !p.rules.Remembers() || killOnly && !p.keeps(e.cfg.PlaceOf(p.p, at)) {
			continue
		}
		if device == "" && len(p.apps) > 0 && !slices.ContainsFunc(p.apps, func(r config.AppRule) bool { return r.Kind != config.AppDevice && r.Kind != config.AppGroup }) {
			continue // only for devices
		}
		if device != "" {
			if _, covered := p.dests(app, nil); !covered {
				continue
			}
		}
		p.rules.Looked(p.p.ID, p.flow(Flow{App: app, At: at, Unplaced: unplaced, Names: names, Lookup: true, Again: again, Sessions: s}), addrs)
	}
	s.Changed()
}
