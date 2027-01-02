package config

import (
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
)

// Block is a place block of a policy's text and its state on this device. One that does not
// work here leaves out its own rules and no others.
type Block struct {
	Place string `json:"place"` // "policy", "app" or "mitm", as behind @place
	// From and To are its first and its last line in the text, from 1.
	From  int         `json:"from"`
	To    int         `json:"to"`
	State string      `json:"state"`
	Lost  []BlockLoss `json:"lost,omitempty"` // with BlockOff: what follows from it
}

const (
	BlockOn    = "on"       // it works here
	BlockOff   = "off"      // this device cannot do it: it never knows which app connects
	BlockHeld  = "held"     // it waits for the person's yes
	BlockMITM  = "mitm_off" // interception is off
	BlockEmpty = "empty"    // nothing to open here: the sites are in the app block, which is off
)

// BlockLoss is one kind of what the rules of a block that is off would do.
type BlockLoss struct {
	What string   `json:"what"`          // "route", "drop", "exclude" or "set"
	Who  []string `json:"who,omitempty"` // the apps, or for set the variables
}

// Blocks are the blocks of a policy's text, in order. It has none if the text has none, as
// before version 2.1, or a mistake.
func (c *Config) Blocks(p Policy) []Block {
	p = c.Effective(p)
	text := hissText(p.Domains)
	if !IsNewer(text) || !strings.Contains(text, "@place") {
		return nil
	}
	at := hiss.Blocks(text)
	if len(at) == 0 && hiss.Placed(text) == nil {
		return nil
	}
	set, tab, errs := hiss.CompileBoth(text)
	if len(errs) > 0 {
		return nil
	}
	apps := slices.ContainsFunc(set.Rules, func(r *hiss.Rule) bool { return r.Apps })
	if len(at) == 0 { // all of it is for one place
		word := "policy"
		if apps {
			word = "app"
		} else if len(tab.Rules) > 0 {
			word = "mitm"
		}
		at = []hiss.BlockOf{{Word: word, End: len(strings.TrimRight(text, "\n"))}}
	}
	line := func(pos int) int { return 1 + strings.Count(text[:min(pos, len(text))], "\n") }
	lost := slices.ContainsFunc(set.Rules, func(r *hiss.Rule) bool { return r.Apps && takesSome(r) })
	// Whether the policy takes something without knowing the app.
	takes := p.AllTraffic && allWithoutApps(set) || len(p.Lists) > 0 || slices.ContainsFunc(set.Rules, func(r *hiss.Rule) bool { return !r.Apps && takesSome(r) })
	var out []Block
	for _, b := range at {
		x := Block{Place: b.Word, From: line(b.Pos), To: line(max(b.End-1, 0)), State: BlockOn}
		switch {
		case b.Word == "app" && NoApps:
			x.State, x.Lost = BlockOff, lossOf(set, b)
		case b.Word != "mitm":
		case p.MITMHeld:
			x.State = BlockHeld
		case !c.MITM.On:
			x.State = BlockMITM
		case NoApps && lost && !takes:
			x.State = BlockEmpty
		}
		out = append(out, x)
	}
	return out
}

// allWithoutApps: with All Traffic the policy takes somebody's where no app is known.
func allWithoutApps(set *hiss.Set) bool {
	_, all := set.AllTraffic(true, "app", "device", "group")
	is, _ := all.Of(func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) { return hiss.Yes(false), fact == "app" })
	return is != hiss.No
}

// appsOf are the apps that a condition asks for, without those behind a "not".
func appsOf(n *hiss.Node, not bool) (out []string) {
	if n == nil || n.Op == hiss.OpFact {
		if n != nil && !not && n.Text == "app" && len(n.Args) > 0 {
			out = append(out, n.Args[0].Value.Value().Text)
		}
		return out
	}
	for _, k := range n.Kids {
		out = append(out, appsOf(k, not != (n.Op == hiss.OpNot))...)
	}
	return out
}

func takesSome(r *hiss.Rule) bool { return r.Does("route") != nil || r.Does("redirect") != nil }

// lossOf is what the rules of an app block do.
func lossOf(set *hiss.Set, b hiss.BlockOf) (out []BlockLoss) {
	who := map[string][]string{}
	add := func(what string, names ...string) {
		for _, n := range names {
			if !slices.Contains(who[what], n) {
				who[what] = append(who[what], n)
			}
		}
		if _, had := who[what]; !had {
			who[what] = nil
		}
	}
	for _, r := range set.Rules {
		if !r.Apps || r.Pos < b.Pos || r.Pos >= b.End {
			continue
		}
		apps := appsOf(r.Target, false)
		if r.Out {
			add("exclude", apps...)
			continue
		}
		if takesSome(r) {
			add("route", apps...)
		}
		if r.Does("drop") != nil {
			add("drop", apps...)
		}
		for _, do := range r.Do {
			if do.Name == "set" {
				add("set", hiss.Shown(do.Arg("var").Text))
			}
		}
	}
	for _, what := range []string{"route", "drop", "exclude", "set"} {
		if names, ok := who[what]; ok {
			out = append(out, BlockLoss{what, names})
		}
	}
	return out
}
