package decide

import (
	"runtime"
	"slices"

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

// noApps: here it is never known which app of this device connects (RULES.md,
// "Where each rule works").
var noApps = runtime.GOOS == "ios" || runtime.GOOS == "linux"

// facts tells rules in Hiss about a flow. ok false: that is not known, and then
// what blocks does and nothing else is opened. What can never be known here is a
// no instead: it would block for ever.
func (p *policy) facts(f Flow) func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
	return func(fact string, in map[string]*hiss.Node) (v hiss.Value, ok bool) {
		switch fact {
		case "app":
			// As for the apps of a policy, a lookup is of the app that asks, if
			// that is known.
			if !f.App.Known() && !f.Lookup && !noApps {
				return v, false
			}
			return hiss.Yes(f.App.Device == "" && p.is(fact, in, f.App)), true
		case "device", "group":
			return hiss.Yes(p.is(fact, in, f.App)), true
		case "network":
			// On the network of a saved router it has that name. Of others only
			// this is known: they are none of those.
			if f.Unplaced {
				return v, false
			}
			name := in["name"].Value().Text
			if f.At != "" && p.e.routerName[f.At] == name {
				return hiss.Yes(true), true
			}
			return hiss.Yes(false), p.e.hasNetwork(name)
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

// is: all that app(...), device(...) or group(...) says is so.
func (p *policy) is(fact string, in map[string]*hiss.Node, a config.App) bool {
	all := p.known[config.AppKey(fact, in)]
	return len(all) > 0 && !slices.ContainsFunc(all, func(r config.AppRule) bool { return !r.Match(a) })
}
