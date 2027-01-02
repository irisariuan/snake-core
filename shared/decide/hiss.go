package decide

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Policies whose rules are in Hiss, version 2 of the rule language. Such rules can
// ask who connects and how, which is told here (facts); all else is as for the
// others.

// compileHiss compiles the rules of a policy in Hiss with its lists. With a
// mistake, which an older Snake may have saved (config.Load), a line is missing that may be what
// blocks a site: then all is blocked.
func compileHiss(c *config.Config, p config.Policy, asn ASNPrefixes) (d *ruleset.Rules, bad string) {
	texts, err := c.HissTexts(p)
	if err == nil {
		var errs []error
		if d, errs = texts.Compile(asn, ask.Names(c.Extensions)); len(errs) == 0 {
			return d, ""
		}
		err = errs[0]
	}
	d, _ = ruleset.CompileHiss("** or 0.0.0.0/0 or ::/0 -> drop", nil)
	return d, err.Error()
}

// RefuseSave says what in the settings a person is not to save over was, though settings
// that have it already are used: RefuseClashes, and rules that turn policies on or off
// without effect (config.BadSwitch).
func RefuseSave(c, was *config.Config) error {
	bad := func(c *config.Config, p config.Policy) error {
		for _, s := range c.Switches(p) {
			if err := c.BadSwitch(p, s, c.AwayProfiles()...); err != nil {
				return fmt.Errorf("policy %q: %w", p.Name, err)
			}
		}
		return nil
	}
	had := map[string]bool{}
	for _, p := range was.Policies {
		if err := bad(was, p); err != nil {
			had[err.Error()] = true
		}
	}
	for _, p := range c.Policies {
		if err := bad(c, p); err != nil && !had[err.Error()] {
			return err
		}
	}
	return RefuseClashes(c, was)
}

// RefuseClashes says which rules of a policy and of its lists, or of two lists, can be
// for the same connection and say different things, where nothing tells which one counts
// (version 2.1). It is for settings that a person saves over was. All else is taken: a
// list can change by itself, and then what both rules are for is blocked
// (Verdict.Against) instead of keeping the settings from being used.
func RefuseClashes(c, was *config.Config) error {
	all := func(c *config.Config, p config.Policy) string {
		return c.HissRules(p) + "\x00\x00" + strings.Join(p.MITM, "\n")
	}
	had := map[string]bool{}
	for _, p := range was.Policies {
		had[all(was, was.Effective(p))] = true
	}
	for _, p := range c.Policies {
		p = c.Effective(p)
		if !config.IsHiss(p.Domains) || len(p.Lists) == 0 || had[all(c, p)] {
			continue
		}
		texts, err := c.HissTexts(p)
		if err != nil || len(texts.All) == 1 {
			continue // Validate tells
		}
		d, errs := texts.Compile(nil, ask.Names(c.Extensions))
		if len(errs) > 0 {
			continue
		}
		from := texts.All
		rule := func(r *hiss.Rule) string {
			return strings.Join(strings.Fields(from[r.Part][r.Pos:min(r.End, len(from[r.Part]))]), " ")
		}
		list, much := d.Set().Clashes()
		if tab := c.TabTexts(p); len(list) == 0 && much == nil && len(tab) > 1 {
			if d, errs := interception.CompileWith(tab, nil, ask.Names(c.Extensions)); len(errs) == 0 {
				from = tab
				list, much = d.Set().Clashes()
			}
		}
		if len(list) > 0 {
			return fmt.Errorf("policy %q and its rule lists: %q and %q can be for the same connection and say different things. Take one of them out, or write a line with prioritize(...) for it in the rules of the policy: in a list it counts only among the lines of that list", p.Name, rule(list[0].One), rule(list[0].Other))
		}
		if much != nil {
			return fmt.Errorf("policy %q and its rule lists: %q is for too much to compare it with the other rules. Write it shorter, or use fewer rule lists", p.Name, rule(much))
		}
	}
	return nil
}

// about says whether the policy has something to do with who opens a flow, and
// whether it names their app, for all that the app does.
func (p *policy) about(f Flow) (some, names bool) {
	if !p.rules.Hiss() || len(p.apps) > 0 {
		return true, len(p.apps) > 0
	}
	some, names = p.rules.About(ruleset.Flow{Facts: p.facts(f)})
	// Rules that name nobody are for all, also when none of them does anything.
	if p.p.AllTraffic {
		all, named := p.rules.TakesAll(ruleset.Flow{Facts: p.facts(f)})
		return some || all != hiss.No, names || named
	}
	if p.left != nil {
		all, _ := p.left.Of(p.facts(f))
		return some || all != hiss.No, names
	}
	return some || len(p.known) == 0, names
}

// leftOut says whom rules in version 2.2 leave out that name apps or devices only for that:
// they are for everybody else. nil: they are not such.
func leftOut(s *hiss.Set) *hiss.All {
	if !slices.ContainsFunc(s.Rules, func(r *hiss.Rule) bool { return r.Out }) {
		return nil
	}
	others := s.Having(slices.DeleteFunc(slices.Clone(s.Rules), func(r *hiss.Rule) bool { return r.Out }))
	if len(config.HissApps(others)) > 0 {
		return nil
	}
	var outs []*hiss.Rule
	for _, r := range s.Rules {
		if r.Out {
			own := *r
			own.Part = 0 // those of the rule lists count here too
			outs = append(outs, &own)
		}
	}
	_, all := s.Having(outs).AllTraffic(false, "app", "device", "group")
	return all
}

// takesAll: all traffic of who opens the flow is the policy's, where it takes all
// (ruleset.Rules.TakesAll).
func (p *policy) takesAll(f Flow) hiss.Sure {
	if !p.rules.Hiss() {
		return hiss.YesSure
	}
	all, _ := p.rules.TakesAll(ruleset.Flow{Facts: p.facts(f)})
	return all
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
// of saved routers, "": away), for on join(...) and on leave(...). It gives back which
// policies they turn on or off, each once, and in which profile, as Clock does. Where one
// rule turns a policy on and another turns it off, it is on.
func (e *Engine) Joined(s *Sessions, from, to string) (out []Turn, profile int) {
	prof, _ := e.cfg.ProfileAt(to)
	if prof != nil {
		profile = prof.ID
	}
	if from == to {
		return nil, profile
	}
	on, seen := map[int]bool{}, map[int]bool{} // see Clock
	var away []*config.Profile                 // see BadSwitch
	if to == "" {
		away = []*config.Profile{prof}
	}
	tell := func(p *policy, at string, join bool) {
		for _, t := range p.rules.Joined(s, p.p.ID, e.routerName[at], join) {
			id, n := e.cfg.PolicyNamed(t.Policy)
			if n == 1 && e.cfg.BadSwitch(p.p, ruleset.Switch{Turn: t, Leave: !join}, away...) == nil {
				on[id] = on[id] || t.On
			}
		}
	}
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || !p.rules.Hiss() || seen[p.p.ID] {
			continue
		}
		seen[p.p.ID] = true
		if from != "" {
			tell(p, from, false)
		}
		if to != "" {
			tell(p, to, true)
		}
	}
	s.Changed()
	for _, id := range slices.Sorted(maps.Keys(on)) {
		out = append(out, Turn{id, on[id]})
	}
	return out, profile
}

// Lifts: a policy that is off, and counts as on while it is not known where the device
// is, goes through this tunnel, which then does not run.
func (e *Engine) Lifts(tunnel string) bool { return e.lifts[tunnel] }

// counts is runs, and while it is not known where the device is, so for a policy that a
// change of the network can turn on. Not for one that goes out directly: nothing would
// say that the device is where that is wanted.
func (p *policy) counts(prof *config.Profile, f Flow) bool {
	if p.runs(prof) {
		return true
	}
	if !f.Unplaced || !p.may || !p.exitIn(prof) {
		return false
	}
	a := p.e.cfg.PlaceOf(p.p, f.At).Action
	return a != config.ActionDirect && a != config.PlaceRouterDecides
}

// Started tells rules in Hiss that an extension started triggers while it looked at
// the traffic of f: on NAME(...) in each policy that is on.
func (e *Engine) Started(f Flow, extension string, all []extension.Start) {
	if f.Sessions == nil {
		return
	}
	prof, _ := e.cfg.ProfileAt(f.At)
	seen := map[int]bool{} // see Clock
	for i := range e.pols {
		p := &e.pols[i]
		if !p.runs(prof) || !p.rules.Hiss() || seen[p.p.ID] {
			continue
		}
		seen[p.p.ID] = true
		for _, s := range all {
			p.rules.Started(p.p.ID, p.flow(f), extension, s.Trigger, s.Text)
		}
	}
	f.Sessions.Changed()
}

// Turn is a policy that rules with on time(...), on join(...) or on leave(...) turn on or off.
type Turn struct {
	ID int
	On bool
}

// Timed: rules start by the clock.
func (e *Engine) Timed() bool {
	return slices.ContainsFunc(e.pols, func(p policy) bool { return p.rules.Timed() })
}

// Clock tells rules in Hiss that the clock went from one moment to another, for
// on time(...). It gives back which policies are to be on or off then, each once,
// and in which profile (its id; 0: by their own switch). at and unplaced are as in
// Flow.
//
// The times of all policies are taken in order, and a policy that was turned on or
// off by one is so for the next: it comes out as if the clock had been watched all
// the time. Of two rules for the same moment the one that turns a policy on wins.
func (e *Engine) Clock(s *Sessions, from, to time.Time, at string, unplaced bool) (out []Turn, profile int) {
	type due struct {
		p  *policy
		at ruleset.Moment
	}
	prof, _ := e.cfg.ProfileAt(at)
	if prof != nil {
		profile = prof.ID
	}
	var all []due
	seen := map[int]bool{} // one is there once for each of its exits, with the same rules
	for i := range e.pols {
		p := &e.pols[i]
		if seen[p.p.ID] {
			continue
		}
		seen[p.p.ID] = true
		for _, m := range p.rules.Due(from, to) {
			all = append(all, due{p, m})
		}
	}
	if len(all) == 0 {
		return nil, profile
	}
	slices.SortStableFunc(all, func(a, b due) int { return a.at.Compare(b.at) })
	on, late := map[int]bool{}, map[int]bool{} // late: see offBefore
	runs := func(p *policy) bool {
		if v, ok := on[p.p.ID]; ok {
			return v
		}
		if prof != nil {
			return prof.Has(p.p.ID)
		}
		return p.own
	}
	for len(all) > 0 {
		n := 1
		for n < len(all) && all[n].at.Compare(all[0].at) == 0 {
			n++
		}
		now := map[int]bool{}
		for _, d := range all[:n] {
			if !runs(d.p) {
				continue
			}
			for _, t := range d.p.rules.Clock(s, d.p.p.ID, d.at, d.p.facts(Flow{At: at, Unplaced: unplaced})) {
				// With another number of them Unsupported tells it.
				if id, k := e.cfg.PolicyNamed(t.Policy); k == 1 {
					now[id] = now[id] || t.On
				}
			}
		}
		maps.Copy(on, now)
		at := all[0].at
		all = all[n:]
		for id, v := range now {
			if p := e.offBefore(id); v && p != nil && !late[id] {
				late[id] = true
				for _, m := range p.rules.Due(at.At, to) {
					all = append(all, due{p, m})
				}
				slices.SortStableFunc(all, func(a, b due) int { return a.at.Compare(b.at) })
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(on)) {
		out = append(out, Turn{id, on[id]})
	}
	s.Changed()
	return out, profile
}

// offBefore is a policy that was off, so that its rules are not compiled, with what
// it does by the clock; nil: it was not, or it does nothing.
func (e *Engine) offBefore(id int) *policy {
	if slices.ContainsFunc(e.pols, func(p policy) bool { return p.p.ID == id }) {
		return nil // it is there all the same (counts)
	}
	for _, p := range e.cfg.Policies {
		if p.ID != id || e.cfg.MayRun(p) || !e.cfg.FolderOn(p) || !config.IsHiss(p.Domains) || p.AllTraffic && !p.AllTrafficRules {
			continue
		}
		if d, bad := compileHiss(e.cfg, p, nil); bad == "" && d.Timed() {
			return &policy{p: p, e: e, rules: d, known: config.HissApps(d.Set())}
		}
	}
	return nil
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
