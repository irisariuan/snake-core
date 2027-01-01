package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// From version 2.1 of the rules on a policy has one text (Policy.Domains): its MITM rules
// stand in there, in "@place mitm { }", and so they can in a rule list. Policy.MITM is
// empty then, but for the person's own rules for a policy from a router.

// holds are the places that a text in version 2.1 has rules for.
type holds struct{ policy, mitm bool }

// held are the answers of placesIn for the last texts.
var held = struct {
	sync.Mutex
	m map[[sha256.Size]byte]holds
}{m: map[[sha256.Size]byte]holds{}}

// placesIn: a mistake counts as a rule.
func placesIn(text string) holds {
	if !IsNewer(text) {
		return holds{policy: true}
	}
	if !strings.Contains(text, "mitm") { // only so is that place named
		return holds{policy: strings.Contains(text, "->") || ruled(text, hiss.Connections)}
	}
	key := sha256.Sum256([]byte(text))
	held.Lock()
	at, ok := held.m[key]
	held.Unlock()
	if ok {
		return at
	}
	at = holds{ruled(text, hiss.Connections), ruled(text, hiss.Interception)}
	held.Lock()
	defer held.Unlock()
	if len(held.m) >= 256 {
		clear(held.m)
	}
	held.m[key] = at
	return at
}

func ruled(text string, place *hiss.Place) bool {
	s, errs := hiss.Compile(text, place)
	return len(s.Rules)+len(errs) > 0
}

// TabTexts are the texts with the MITM rules of a policy in Hiss, for
// interception.CompileAll: its MITM tab, its own text, and its rule lists, as far as they
// have some. A router carries out those that it says itself.
func (c *Config) TabTexts(p Policy) (out []string) {
	if !p.inHiss() {
		return nil
	}
	if len(p.MITM) > 0 {
		out = append(out, hissText(p.MITM))
	}
	if p.From != nil {
		return out
	}
	add := func(lines []string) {
		if text := hissText(lines); IsNewer(text) && placesIn(text).mitm {
			out = append(out, text)
		}
	}
	add(p.Domains)
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok {
			add(l.Domains)
		}
	}
	return out
}

// HasTab reports whether the policy says something about interception.
func (c *Config) HasTab(p Policy) bool { return p.HasMITM() || len(c.TabTexts(p)) > 0 }

// TabMark is the same for policies that open the same sites and do the same there, by
// rules in version 2.1: what the person says yes to. It has the MITM rules with all that
// names stand for, and if one is for more than sites that it names, what the policy takes
// too. "": it has none in that version.
func (c *Config) TabMark(p Policy) string {
	if texts := c.TabTexts(p); slices.ContainsFunc(texts, IsNewer) {
		return c.tabMark(p, texts)
	}
	return ""
}

// SameTab reports whether the MITM rules of p, which are in version 2.1, are those of old,
// in the settings was, also if these were in version 2.
func (c *Config) SameTab(p Policy, was *Config, old Policy) bool {
	texts := was.TabTexts(old)
	return len(texts) > 0 && c.TabMark(p) == was.tabMark(old, texts)
}

func (c *Config) tabMark(p Policy, texts []string) string {
	h := sha256.New()
	d, errs := interception.CompileAll(texts, nil)
	if len(errs) > 0 {
		fmt.Fprintf(h, "%q", texts)
		return hex.EncodeToString(h.Sum(nil)[:16])
	}
	s := d.Set()
	wide := len(s.Vars) > 0
	for _, r := range s.Rules {
		fmt.Fprintf(h, "%v %q\n", r.Out, r.Key())
		wide = wide || !r.Out && reachOf(r.Target) != named
	}
	fmt.Fprintln(h, p.TakesNothing())
	if wide {
		fmt.Fprintln(h, c.Traffic(p))
	}
	if len(s.Vars) > 0 { // with the values that they begin with
		for _, t := range texts {
			for _, n := range hiss.Definitions(t) {
				if n.Kind == "var" {
					fmt.Fprintf(h, "%q\n", n.Line)
				}
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// reach is for which sites a rule is.
type reach int

const (
	named   reach = iota // those that it names
	policys              // those that the policy names: "*"
	any_                 // others too
)

func reachOf(n *hiss.Node) reach {
	switch n.Op {
	case hiss.OpSite:
		switch text := n.String(); {
		case text == "*":
			return policys
		case !strings.ContainsAny(text, "*~") && !strings.HasPrefix(text, "/"):
			return named
		}
	case hiss.OpOr:
		out := named
		for _, k := range n.Kids {
			out = max(out, reachOf(k))
		}
		return out
	case hiss.OpAnd:
		out := any_
		for _, k := range n.Kids {
			out = min(out, reachOf(k))
		}
		return out
	}
	return any_
}

// Traffic is the same for policies in Hiss that are for the same connections.
func (c *Config) Traffic(p Policy) string {
	h := sha256.New()
	fmt.Fprintf(h, "%v %v %q %q\n", p.AllTraffic, p.AllTrafficRules, p.Apps, p.ExcludeApps)
	set, texts, err := c.hissSet(p)
	if err != nil {
		fmt.Fprintf(h, "%q", texts)
	} else {
		for _, r := range set.Rules {
			fmt.Fprintf(h, "%v %q\n", r.Out, r.Key())
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// Agree is what a policy with these MITM rules goes on with while others wait, if some are
// in version 2.1: all of its texts, as the names in one and "*" need the others.
func (c *Config) Agree(p Policy) (a MITMAgreed, ok bool) {
	mark := c.TabMark(p)
	if mark == "" {
		return a, false
	}
	a = MITMAgreed{Content: p.Content, Auto: p.MITMAuto, Redirects: c.Redirects(p), Mark: mark}
	if texts, err := c.HissTexts(p); err == nil {
		a.Lines, a.Texts = p.MITM, texts
	}
	return a, true
}

// texts are those with MITM rules.
func (a *MITMAgreed) texts() (out []string) {
	if len(a.Lines) > 0 {
		out = append(out, hissText(a.Lines))
	}
	for _, t := range a.Texts {
		if IsNewer(t) && placesIn(t).mitm {
			out = append(out, t)
		}
	}
	return out
}

// set are the rules for connections that were agreed to along with them.
func (a *MITMAgreed) set() (*hiss.Set, error) {
	d, errs := ruleset.CompileHissAll(a.Texts, nil)
	return d.Set(), errors.Join(errs...)
}

// AnySite: some of the rules are for sites that neither they nor the policy's rules then
// name, so for other connections they would open others.
func (a *MITMAgreed) AnySite() bool {
	d, errs := interception.CompileAll(a.texts(), nil)
	return len(errs) > 0 || slices.ContainsFunc(d.Set().Rules, func(r *hiss.Rule) bool { return !r.Out && reachOf(r.Target) == any_ })
}

// TabError is what is wrong with the MITM rules of a policy in Hiss, which then opens no
// site.
func (c *Config) TabError(p Policy) error {
	if err := TabMistake(p.MITM); err != nil {
		return err
	}
	texts := c.TabTexts(p)
	if len(texts) == 0 {
		return nil
	}
	d, errs := interception.CompileAll(texts, nil)
	if len(errs) > 0 {
		return errs[0]
	}
	return CheckHissApps(d.Set())
}
