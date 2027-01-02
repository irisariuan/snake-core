package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
)

// From version 2.1 of the rules on a policy has one text (Policy.Domains): its MITM rules
// stand in there, in "@place mitm { }", and so they can in a rule list. Policy.MITM is
// empty then, but for the person's own rules for a policy from a router.

// held are the last answers of hasRules, by the place and the text.
var held = struct {
	sync.Mutex
	m map[[sha256.Size]byte]bool
}{m: map[[sha256.Size]byte]bool{}}

// hasRules: a text in version 2.1 has rules for the place. A mistake counts as one.
func hasRules(text string, place *hiss.Place) bool {
	mitm := place == hiss.Interception
	if !IsNewer(text) {
		return !mitm
	}
	if mitm && !strings.Contains(text, "mitm") { // only so is that place named
		return false
	}
	key := sha256.Sum256([]byte(fmt.Sprint(mitm, text)))
	held.Lock()
	yes, ok := held.m[key]
	held.Unlock()
	if ok {
		return yes
	}
	yes = ruled(text, place)
	held.Lock()
	defer held.Unlock()
	if len(held.m) >= 256 {
		clear(held.m)
	}
	held.m[key] = yes
	return yes
}

func opensIn(text string) bool { return hasRules(text, hiss.Interception) }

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
		if text := hissText(lines); opensIn(text) {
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
// names stand for and the order of those that have one, and if one is for more than sites
// that it names, what the policy takes too. "": it has none in that version.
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
	texts = upgraded(h, texts, hiss.Interception)
	d, errs := interception.CompileAll(texts, nil)
	if len(errs) > 0 {
		fmt.Fprintf(h, "%q", texts)
		return hex.EncodeToString(h.Sum(nil)[:16])
	}
	s := d.Set()
	vars := hasVars(s)
	wide := vars
	writeRules(h, s.Rules)
	for _, r := range s.Rules {
		wide = wide || !r.Out && reachOf(r.Target) != named || hasStar(r.Target)
	}
	fmt.Fprintln(h, c.TakesNothing(p))
	if wide {
		fmt.Fprintln(h, c.Traffic(p))
	}
	if vars {
		writeVars(h, texts, s.Rules)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// writeVars writes the values that the variables of these rules begin with.
func writeVars(h io.Writer, texts []string, rules []*hiss.Rule) {
	all := keys(rules)
	for _, t := range texts {
		for _, n := range hiss.Definitions(t) {
			if n.Kind == "var" && strings.Contains(all, n.Name) {
				fmt.Fprintf(h, "%q\n", n.Line)
			}
		}
	}
}

// hasVars: the rules may have something to do with a variable. A policy can have some that
// only its other rules are about.
func hasVars(s *hiss.Set) bool {
	if len(s.Vars) == 0 {
		return false
	}
	all := keys(s.Rules)
	for n := range s.Vars {
		n, _, _ = strings.Cut(n, "\x00") // a local one has its block behind it
		if strings.Contains(all, n) {
			return true
		}
	}
	return false
}

// keys is where to look for the name of a variable: anywhere in a rule, so that none is
// missed. With a short name that can be wrong the other way.
func keys(rules []*hiss.Rule) string {
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(r.Key() + "\n")
	}
	return b.String()
}

// upgraded are the texts with those in version 2 as they are in 2.1: there all lines have
// an order, and what Upgrade puts in a sequence is where that counts. Where it cannot say
// the same, the text stays and h is told that its lines have an order.
func upgraded(h io.Writer, texts []string, place *hiss.Place) []string {
	texts = slices.Clone(texts)
	for i, text := range texts {
		if IsNewer(text) {
			continue
		}
		var up hiss.Upgraded
		if place == hiss.Interception {
			up = hiss.Upgrade("", text)
		} else {
			up = hiss.Upgrade(text, "")
		}
		if slices.ContainsFunc(up.Notes, func(n hiss.UpgradeNote) bool { return n.Lost }) {
			fmt.Fprintln(h, "in order", i)
			continue
		}
		texts[i] = up.Text
	}
	return texts
}

// writeRules writes what the rules say, and which of them stand in one sequence.
func writeRules(h io.Writer, rules []*hiss.Rule) {
	type sequence struct{ part, seq int }
	lines := map[sequence]map[int]bool{}
	for _, r := range rules {
		if at := (sequence{r.Part, r.Seq}); r.Seq > 0 {
			if lines[at] == nil {
				lines[at] = map[int]bool{}
			}
			lines[at][r.Pos] = true
		}
	}
	number := map[sequence]int{}
	for _, r := range rules {
		fmt.Fprintf(h, "%v %q", r.Out, r.Key())
		if at := (sequence{r.Part, r.Seq}); len(lines[at]) > 1 { // one line alone has no order
			if number[at] == 0 {
				number[at] = len(number) + 1
			}
			fmt.Fprintf(h, " in %d", number[at])
		}
		fmt.Fprintln(h)
	}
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
		case !strings.ContainsAny(text, "*?~") && !strings.HasPrefix(text, "/"):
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

// hasStar: whether the rule fits goes by what the policy names.
func hasStar(n *hiss.Node) bool {
	return n.Op == hiss.OpSite && n.String() == "*" || slices.ContainsFunc(n.Kids, hasStar)
}

// TakesNothing is Policy.TakesNothing for a policy whose rule lists have only MITM rules,
// too.
func (c *Config) TakesNothing(p Policy) bool {
	if len(p.Lists) > 0 && p.inHiss() && !slices.ContainsFunc(p.Lists, func(n string) bool {
		l, ok := c.List(n)
		return ok && (len(l.ASNs)+len(l.CIDRs) > 0 || hasRules(hissText(l.Domains), hiss.Connections))
	}) {
		p.Lists = nil
	}
	return p.TakesNothing()
}

// sets finds lines that give a variable a value.
var sets = regexp.MustCompile(`\bset\s*\(`)

// Traffic is the same for policies in Hiss that are for the same connections.
func (c *Config) Traffic(p Policy) string {
	h := sha256.New()
	fmt.Fprintf(h, "%v %v %q %q\n", p.AllTraffic, p.AllTrafficRules, p.Apps, p.ExcludeApps)
	if p.AllTraffic && IsNewer22(hissText(p.Domains)) { // whose traffic that is
		if texts, err := c.HissTexts(p); err == nil {
			d, _ := texts.Compile(nil, nil)
			_, all := d.Set().AllTraffic(false, "app", "device", "group")
			fmt.Fprintf(h, "%q\n", all.Key())
		}
	}
	set, texts, err := c.hissSet(p)
	if err == nil && len(set.Vars) > 0 {
		writeVars(h, texts.All, set.Rules)
		// What they are later goes by the order of the lines that set them. Only those
		// texts are upgraded, as that takes long for a large one.
		if slices.ContainsFunc(texts.All, func(t string) bool { return !IsNewer(t) && sets.MatchString(t) }) {
			for i, t := range texts.All {
				if sets.MatchString(t) {
					texts.All[i] = upgraded(h, []string{t}, hiss.Connections)[0]
				}
			}
			d, errs := texts.Compile(nil, nil)
			set, err = d.Set(), errors.Join(errs...)
		}
	}
	if err != nil {
		fmt.Fprintf(h, "%q", texts.All)
	} else {
		writeRules(h, set.Rules)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// Agree is what a policy with these MITM rules goes on with while others wait, if some are
// in version 2.1: its texts with such rules, and all of them if one has "*", which is what
// the others name.
func (c *Config) Agree(p Policy) (a MITMAgreed, ok bool) {
	mark := c.TabMark(p)
	if mark == "" {
		return a, false
	}
	a = MITMAgreed{Content: p.Content, Auto: p.MITMAuto, Redirects: c.Redirects(p), Mark: mark}
	if p.From != nil { // the router carried out those in its text
		a.Lines = p.MITM
	} else if texts, err := c.HissTexts(p); err == nil {
		a.Lines, a.Texts, a.Lists, a.Unused = p.MITM, texts.All, texts.Lists, p.AllTraffic && !p.AllTrafficRules
		if !IsNewer22(texts.All[0]) {
			a.Lists = nil // an app from before would lose them
		}
		if !a.stars() {
			a.Texts, a.Lists = slices.DeleteFunc(texts.All, func(t string) bool { return !opensIn(t) }), nil // the others can be long
		}
	}
	return a, true
}

// texts are those with MITM rules.
func (a *MITMAgreed) texts() (out []string) {
	if len(a.Lines) > 0 {
		out = append(out, hissText(a.Lines))
	}
	for _, t := range a.Texts {
		if opensIn(t) {
			out = append(out, t)
		}
	}
	return out
}

// stars: some are for what the policy's other rules name, so these count too.
func (a *MITMAgreed) stars() bool {
	return slices.ContainsFunc(a.texts(), func(t string) bool { return strings.Contains(t, "*") })
}

// set are the rules for connections that were agreed to along with them.
func (a *MITMAgreed) set() (*hiss.Set, error) {
	if a.Unused {
		return &hiss.Set{}, nil
	}
	d, errs := HissTexts{a.Texts, a.Lists}.Compile(nil, nil)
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

// HoldTab has the MITM rules of p wait for the person's yes if they are in version 2.1 and
// not those that it had as old, in the settings was, which go on meanwhile.
func (c *Config) HoldTab(p *Policy, was *Config, old Policy) {
	if p.MITMHeld {
		c.narrow(p, was, old)
		return
	}
	if c.TabMark(*p) == "" || c.SameTab(*p, was, old) {
		return
	}
	p.MITMHeld, p.MITMAgreed = true, nil
	if old.MITMHeld {
		return
	}
	p.MITMAgreed = was.inUse(old)
	if p.MITMAgreed != nil && c.Traffic(*p) != was.Traffic(old) {
		p.MITMAgreed = c.forOthers(*p, *p.MITMAgreed)
	}
}

// HoldAsked is for a policy that an app has wait for the person's yes (MITMHeld) without
// saying what goes on meanwhile: what it had as old, in the settings was, or went on with
// then (MITMAgreed of both). Where its MITM rules, which are in version 2.1, are those that
// the person agreed to before, there is nothing to wait for.
func (c *Config) HoldAsked(p *Policy, was *Config, old Policy) {
	if !p.MITMHeld {
		return
	}
	same := c.sameRules(*p, was, old)
	if same && old.MITMHeld && SameContent(p.Content, old.Content) && p.MITMAuto == old.MITMAuto {
		return // nothing is new, and that waited already
	}
	mark := c.TabMark(*p)
	if mark == "" {
		if old.MITMHeld {
			c.narrow(p, was, old)
		}
		return
	}
	var a *MITMAgreed
	if old.MITMHeld {
		a = old.MITMAgreed
	} else {
		a = was.inUse(old)
	}
	if a != nil && !same && c.Traffic(*p) != was.Traffic(old) {
		a = c.forOthers(*p, *a)
	}
	p.MITMAgreed = a
	if a == nil || !SameContent(p.Content, a.Content) || p.MITMAuto && !a.Auto {
		return
	}
	if a.Mark != mark && (a.Mark != "" || old.MITMHeld || !c.SameTab(*p, was, old)) {
		return
	}
	led := a.redirects()
	if !slices.ContainsFunc(c.Redirects(*p), func(r string) bool { return !led[r] }) {
		p.MITMHeld, p.MITMAgreed = false, nil
	}
}

// narrow is for a policy that waited already as old, in the settings was: what goes on may
// open no more than it did then.
func (c *Config) narrow(p *Policy, was *Config, old Policy) {
	if a := p.MITMAgreed; a != nil && len(a.Texts) > 0 && !c.sameRules(*p, was, old) && c.Traffic(*p) != was.Traffic(old) {
		p.MITMAgreed = c.forOthers(*p, *a)
	}
}

// sameRules: both have the same rules, letter for letter, also in their rule lists.
func (c *Config) sameRules(p Policy, was *Config, old Policy) bool {
	return p.AllTraffic == old.AllTraffic && p.AllTrafficRules == old.AllTrafficRules && (p.From == nil) == (old.From == nil) &&
		slices.Equal(p.Apps, old.Apps) && slices.Equal(p.ExcludeApps, old.ExcludeApps) && slices.Equal(p.Domains, old.Domains) &&
		slices.Equal(p.ASNs, old.ASNs) && slices.Equal(p.CIDRs, old.CIDRs) && slices.Equal(p.MITM, old.MITM) && slices.Equal(p.Lists, old.Lists) &&
		!slices.ContainsFunc(p.Lists, func(n string) bool {
			a, ok := c.List(n)
			b, had := was.List(n)
			return ok != had || !slices.Equal(a.Domains, b.Domains) || !slices.Equal(a.ASNs, b.ASNs) || !slices.Equal(a.CIDRs, b.CIDRs)
		})
}

// inUse is Agree for a policy of which nothing waits, in either version; nil: it has no
// MITM rules.
func (c *Config) inUse(p Policy) *MITMAgreed {
	if !c.HasTab(p) {
		return nil
	}
	a, ok := c.Agree(p)
	if !ok {
		a = MITMAgreed{Lines: p.MITM, Content: p.Content, Auto: p.MITMAuto, Redirects: c.Redirects(p)}
	}
	return &a
}

// forOthers is what is left of a for the policy p, which is for other connections than when
// that was agreed to; nil: nothing.
func (c *Config) forOthers(p Policy, a MITMAgreed) *MITMAgreed {
	if len(a.Texts) == 0 || a.AnySite() || c.TakesNothing(p) {
		return nil // they would open other sites
	}
	a.Content = nil // that would change those too
	return &a
}

// JoinTab makes one text of a policy in version 2.1 that was a router's and has a MITM tab
// of the person's. Where that cannot be, both stay.
func (p *Policy) JoinTab() {
	if !p.twoTexts() || !IsHiss(p.Domains) || !IsHiss(p.MITM) {
		return
	}
	text, tab := hissText(p.Domains), hissText(p.MITM)
	if !IsNewer(text) {
		return
	}
	if !IsNewer(tab) {
		up := hiss.Upgrade("", tab)
		if slices.ContainsFunc(up.Notes, func(n hiss.UpgradeNote) bool { return n.Lost }) {
			return
		}
		tab = up.Text
	}
	lines := strings.Split(strings.TrimSpace(tab), "\n")[1:]
	if i := slices.IndexFunc(lines, func(l string) bool { return slices.Equal(strings.Fields(l), []string{"@place", "mitm"}) }); i >= 0 {
		lines = append(slices.Clone(lines), "}")
		lines[i] = "@place mitm {"
	}
	all := slices.Concat(p.Domains, lines)
	if checkHissText(hissText(all)) == nil {
		p.Domains, p.MITM = all, nil
	}
}
