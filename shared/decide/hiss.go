package decide

import (
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Policies whose rules are in Hiss, version 2 of the rule language. Such rules can
// ask who connects and how, which is told here (facts); all else is as for the
// others.

// compileHiss compiles the rules of a policy in Hiss with its lists. With a
// mistake, which checked settings do not have, a line is missing that may be what
// blocks a site: then all is blocked.
func compileHiss(c *config.Config, p config.Policy, asn ASNPrefixes) (d *ruleset.Rules, bad string) {
	texts, err := c.HissTexts(p)
	if err == nil {
		var errs []error
		if d, errs = ruleset.CompileHissAll(texts, asn); len(errs) == 0 {
			return d, ""
		}
		err = errs[0]
	}
	d, _ = ruleset.CompileHiss("** or 0.0.0.0/0 or ::/0 -> drop", nil)
	return d, err.Error()
}

// about says whether the policy has something to do with who opens a flow, and
// whether it names their app, for all that the app does.
func (p *policy) about(f Flow) (some, names bool) {
	if !p.rules.Hiss() || len(p.apps) > 0 {
		return true, len(p.apps) > 0
	}
	some, names = p.rules.About(ruleset.Flow{Facts: p.facts(f)})
	// Rules that name nobody are for all, also when none of them does anything.
	return some || p.p.AllTraffic || len(p.known) == 0, names
}

func (p *policy) isAbout(f Flow) bool { some, _ := p.about(f); return some }

// networks are the names in network("...") that no saved router has.
func (e *Engine) networks(s *hiss.Set) (out []string) {
	s.Walk(func(n *hiss.Node) {
		if n.Op != hiss.OpFact || n.Text != "network" || len(n.Args) == 0 {
			return
		}
		if name := n.Args[0].Value.Value().Text; !e.hasNetwork(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	})
	return out
}

// onNetwork reports whether the device, at the place as Flow.At, is on the network
// of this name. On that of a saved router it has the router's name. Of others only
// this is known: they are none of those.
func (e *Engine) onNetwork(at, name string) (v hiss.Value, ok bool) {
	if at != "" && e.routerName[at] == name {
		return hiss.Yes(true), true
	}
	return hiss.Yes(false), e.hasNetwork(name)
}

// OnNetwork is what network(name) is at a place, as Flow.At and Unplaced.
func (e *Engine) OnNetwork(at string, unplaced bool, name string) (v hiss.Value, ok bool) {
	if unplaced {
		return v, false
	}
	return e.onNetwork(at, name)
}

func (e *Engine) hasNetwork(name string) bool {
	for _, n := range e.routerName {
		if n == name {
			return true
		}
	}
	return false
}

// Joined tells rules in Hiss that the device came from one place to another (keys
// of saved routers, "": away), for on join(...) and on leave(...).
func (e *Engine) Joined(s *Sessions, from, to string) {
	if from == to {
		return
	}
	prof, _ := e.cfg.ProfileAt(to)
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || !p.rules.Hiss() {
			continue
		}
		if from != "" {
			p.rules.Joined(s, p.p.ID, e.routerName[from], false)
		}
		if to != "" {
			p.rules.Joined(s, p.p.ID, e.routerName[to], true)
		}
	}
	s.Changed()
}

// Turn is a policy that rules with on time(...) turn on or off.
type Turn struct {
	ID int
	On bool
}

// Timed: rules start by the clock.
func (e *Engine) Timed() bool {
	return slices.ContainsFunc(e.pols, func(p policy) bool { return p.rules.Timed() })
}

// Clock tells rules in Hiss that the clock went from one moment to another, for
// on time(...). It gives back which policies are to be on or off then, each once.
// at and unplaced are as in Flow. The times of all policies are taken in order;
// of two rules for the same moment the one that turns a policy on wins.
func (e *Engine) Clock(s *Sessions, from, to time.Time, at string, unplaced bool) (out []Turn) {
	type due struct {
		p  *policy
		at ruleset.Moment
	}
	prof, _ := e.cfg.ProfileAt(at)
	var all []due
	for i := range e.pols {
		if p := &e.pols[i]; p.runs(prof) {
			for _, m := range p.rules.Due(from, to) {
				all = append(all, due{p, m})
			}
		}
	}
	if len(all) == 0 {
		return nil
	}
	slices.SortStableFunc(all, func(a, b due) int { return a.at.Compare(b.at) })
	last := map[int]ruleset.Moment{}
	for _, d := range all {
		for _, t := range d.p.rules.Clock(s, d.p.p.ID, d.at, d.p.facts(Flow{At: at, Unplaced: unplaced})) {
			id, n := policyNamed(e.cfg, t.Policy)
			if n != 1 {
				continue // Unsupported tells it
			}
			was, had := last[id]
			last[id] = d.at
			if !had {
				out = append(out, Turn{id, t.On})
				continue
			}
			i := slices.IndexFunc(out, func(o Turn) bool { return o.ID == id })
			out[i].On = t.On || out[i].On && was.Compare(d.at) == 0
		}
	}
	s.Changed()
	return out
}

// policyNamed is the policy with this name, and how many have it.
func policyNamed(c *config.Config, name string) (id, n int) {
	for _, p := range c.Policies {
		if p.Name == name {
			id = p.ID
			n++
		}
	}
	return id, n
}

// facts tells rules in Hiss about a flow. ok false: that is not known, and then
// what blocks does and nothing else is opened. What can never be known here is a
// no instead: it would block for ever.
func (p *policy) facts(f Flow) func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
	return func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
		switch fact {
		case "app", "device", "group":
			// As for the apps of a policy, a lookup is of the app that asks, if
			// that is known.
			if v, ok = config.WhoFact(fact, in, f.App, p.known); !ok && f.Lookup {
				return hiss.Yes(false), true
			}
			return v, ok
		case "network":
			if f.Unplaced {
				return v, false
			}
			return p.e.onNetwork(f.At, in["name"].Value().Text)
		case "port":
			return hiss.Value{Kind: hiss.Number, Num: float64(f.Port)}, f.Port != 0
		case "protocol":
			if f.Network == "" {
				return v, false
			}
			word := func(s string) hiss.Value { return hiss.Value{Kind: hiss.Word, Text: s} }
			if f.Network == "udp" && f.Port == 443 { // QUIC is UDP
				return hiss.Value{Kind: hiss.Word, List: []hiss.Value{word("udp"), word("quic")}}, true
			}
			return word(f.Network), true
		}
		return v, false
	}
}
