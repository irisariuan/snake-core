package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// A policy's MITM tab (Policy.MITM) is in Hiss like its other rules: if it begins
// with "@rules 2". It counts as one whole: no line of it is taken alone, neither
// for what waits for a yes nor for what is kept on one device. From version 2.1 on it is
// a part of the policy's text: see onetext.go.

// NoApps: on this system it is never known which app connects (RULES.md, "Where
// each rule works").
var NoApps = runtime.GOOS == "ios" || runtime.GOOS == "linux"

// tabLines checks a MITM tab in either version, and gives it as it is saved.
func tabLines(lines []string) ([]string, error) {
	if !IsHiss(lines) {
		return siteLines(lines)
	}
	d, errs := interception.Compile(strings.Join(lines, "\n"), nil)
	if len(errs) > 0 {
		var e *hiss.Error
		if text := strings.Join(lines, "\n"); errors.As(errs[0], &e) {
			return nil, fmt.Errorf("line %d: %w", 1+strings.Count(text[:min(e.Pos, len(text))], "\n"), errs[0])
		}
		return nil, errs[0]
	}
	if err := NotYet(hissText(lines), d.Set(), hiss.Interception); err != nil {
		return nil, err
	}
	return lines, CheckHissApps(d.Set())
}

// checkMITMVersion: a policy's rules and its MITM tab are in one version, as "*"
// in the tab is what the rules name.
func (c *Config) checkMITMVersion(p Policy) error {
	tab, rules := IsHiss(p.MITM), IsHiss(p.Domains)
	switch {
	case tab && !rules && len(p.Domains)+len(p.ASNs)+len(p.CIDRs) > 0:
		return errors.New("the MITM tab is in version 2 of the rules and the policy's rules are in version 1: change them to version 2 too")
	case rules && !tab && len(p.MITM) > 0:
		return errors.New("the policy's rules are in version 2 and its MITM tab is in version 1: change that to version 2 too")
	case tab && !rules && p.From != nil:
		// The router may add rules in version 1 any time, and nobody could change them.
		return errors.New("the policy is from a router whose rules are in version 1, so its MITM tab has to be in version 1 too")
	case (rules || tab) && len(p.MITMLists) > 0:
		return errors.New("lists of MITM rules are in version 1 and cannot be used by a policy in version 2 yet: copy their rules into the MITM tab")
	case tab && p.RulesHere != nil && len(p.RulesHere.MITM) > 0:
		return errOnlyWhole
	}
	return nil
}

// twoTexts: the policy is the person's own, in version 2.1, and has a MITM tab.
func (p *Policy) twoTexts() bool {
	return p.From == nil && len(p.MITM) > 0 && (IsNewer(hissText(p.MITM)) || IsNewer(hissText(p.Domains)))
}

var errTwoTexts = errors.New("in version 2.1 a policy has one text: its MITM rules stand among its other rules, in @place mitm { }, and not in a tab of their own")

var errOnlyWhole = errors.New("rules in version 2 count together, so single ones cannot be kept on this device only: keep the whole policy here, or none of its rules")

// inHiss: the policy's rules or its MITM tab are.
func (p *Policy) inHiss() bool { return IsHiss(p.Domains) || IsHiss(p.MITM) }

// hissSet are the rules for connections that a policy goes by, with those of its
// lists: none while it takes all traffic without them (Rules).
func (c *Config) hissSet(p Policy) (*hiss.Set, []string, error) {
	if p.AllTraffic && !p.AllTrafficRules {
		p.Domains, p.Lists = []string{hissHead}, nil
	}
	texts, err := c.HissTexts(p)
	if err != nil {
		return nil, nil, err
	}
	d, errs := ruleset.CompileHissAll(texts, nil)
	return d.Set(), texts, errors.Join(errs...)
}

// HissSet are the rules for connections of a policy whose MITM tab is in Hiss, for
// "*" there.
func (c *Config) HissSet(p Policy) (*hiss.Set, error) {
	set, _, err := c.hissSet(p)
	return set, err
}

// TabExtensions are the names of the extensions that a MITM tab runs or whose names it
// uses, in either version.
func TabExtensions(lines []string) (out []string) {
	if !slices.ContainsFunc(lines, func(l string) bool { return tabRuns.MatchString(l) }) {
		return nil
	}
	if IsHiss(lines) {
		d, _ := interception.Compile(strings.Join(lines, "\n"), nil)
		for _, u := range d.Set().Uses {
			out = append(out, u.Extension)
		}
		for _, r := range d.Set().Rules {
			for _, do := range r.Do {
				if do.Name == "run" {
					out = append(out, do.Arg("extension").Text)
				}
			}
		}
		return out
	}
	for _, line := range lines {
		if !tabRuns.MatchString(line) {
			continue
		}
		if l, err := sitelist.Read(line); err == nil && l.Action != nil && len(l.Action.Rules) > 0 && l.Action.Rules[0].Run != nil {
			out = append(out, l.Action.Rules[0].Run.Name)
		}
	}
	return out
}

var tabRuns = regexp.MustCompile(`(?i)extension|run`)

// interceptHiss is Intercepts for a policy in Hiss; ok false: nothing is opened.
// While its tab waits for a yes it goes on with what was agreed to before, unless
// a rule leads some site elsewhere that nobody agreed to: which sites those are is
// not taken apart.
func (c *Config) interceptHiss(p Policy) (x Intercept, ok bool) {
	texts, auto := c.TabTexts(p), p.MITMAuto
	x.Content = p.Content
	var agreed *MITMAgreed
	if p.MITMHeld {
		a := p.MITMAgreed
		if a == nil || len(a.Lines) > 0 && !IsHiss(a.Lines) { // from when the policy was in version 1
			return x, false
		}
		had := a.redirects()
		if slices.ContainsFunc(c.Redirects(p), func(r string) bool { return !had[r] }) {
			return x, false
		}
		agreed, texts, auto, x.Content = a, a.texts(), a.Auto, a.Content
	}
	if len(texts) == 0 {
		texts = []string{hissHead}
	}
	x.Hiss, x.Auto, x.Extensions = texts, auto, c.Extensions
	if slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(t, "*") }) {
		var err error
		if agreed != nil && len(agreed.Texts) > 0 { // the sites that "*" had then
			x.Rules, err = agreed.set()
		} else {
			x.Rules, _, err = c.hissSet(p)
		}
		if err != nil {
			return x, false
		}
	}
	return x, true
}

const hissHead = "@rules 2"

// redirectsIn are the rules with redirect in a text in Hiss, each with all that
// decides about it: one that is changed is another one.
func redirectsIn(lines []string) (out []string) {
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "redirect") {
		return nil
	}
	d, errs := ruleset.CompileHiss(text, nil)
	if len(errs) > 0 { // it is not used
		return []string{hissHead + " redirect"}
	}
	for _, r := range d.Set().Rules {
		if r.Does("redirect") != nil {
			sum := sha256.Sum256([]byte(r.Key()))
			out = append(out, hissHead+" redirect "+hex.EncodeToString(sum[:16]))
		}
	}
	return out
}

// hissRedirects is Redirects for a policy in Hiss.
func (c *Config) hissRedirects(p Policy) (out []string) {
	add := func(lines []string) {
		if IsHiss(lines) {
			out = append(out, redirectsIn(lines)...)
			return
		}
		for _, l := range lines {
			if redirects.MatchString(l) {
				out = append(out, l)
			}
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

// hissNeeds is MITMNeeds for a policy in Hiss.
func (c *Config) hissNeeds(p Policy) ([]NeedSite, error) {
	if err := c.checkMITMVersion(p); err != nil {
		return nil, err
	}
	if _, err := tabLines(p.MITM); err != nil {
		return nil, err
	}
	set, texts, err := c.hissSet(p)
	if err != nil {
		return nil, err
	}
	tab, errs := interception.CompileAll(c.TabTexts(p), set)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	out, seen := []NeedSite{}, map[NeedSite]bool{}
	for _, r := range set.Rules {
		to := r.Does("redirect")
		if to == nil {
			continue
		}
		if all, _ := to.Leads(); !slices.ContainsFunc(all, func(l string) bool { _, err := netip.ParseAddr(l); return err != nil }) {
			continue // the server there is asked for the old name
		}
		src := texts[r.Part]
		rule := strings.Join(strings.Fields(src[r.Pos:min(r.End, len(src))]), " ")
		(&hiss.Set{Rules: []*hiss.Rule{{Target: r.Target}}}).Walk(func(n *hiss.Node) {
			if n.Op != hiss.OpSite || len(out) >= needsMax {
				return
			}
			s := NeedSite{Rule: rule, Site: n.String(), State: NeedLines}
			if seen[s] {
				return
			}
			seen[s] = true
			// A site that the pattern stands for tells it for all of them.
			at := interception.Conn{Site: sampleOf(s.Site), Policy: p.ID}
			switch {
			case tab.Excludes(at):
				s.State = NeedLeftOut
			case tab.Opens(at):
				s.State = NeedListed
			case p.MITMAuto:
				s.State = NeedAuto
			}
			if s.State == NeedListed || s.State == NeedAuto {
				if p.MITMHeld {
					s.State = NeedHeld
				} else if !c.MITM.On {
					s.State = NeedOff
				}
			}
			out = append(out, s)
		})
	}
	return out, nil
}

// sampleOf is a name that a pattern has.
func sampleOf(site string) string {
	site = strings.TrimPrefix(site, "=")
	if i := strings.LastIndexByte(site, '*'); i >= 0 {
		if site = strings.TrimPrefix(site[i+1:], "."); site == "" {
			return "www.example.com"
		}
		return "www." + site
	}
	return strings.ToLower(match.Normalize(site))
}

// WhoFact answers app(...), device(...) and group(...) about whose connection it
// is; all are those of the rules (HissApps). ok false: that is not known.
func WhoFact(fact string, in map[string]*hiss.Node, a App, all map[string][]AppRule) (v hiss.Value, ok bool) {
	if fact == "app" && !a.Known() && !NoApps {
		return v, false
	}
	rules := all[AppKey(fact, in)]
	is := len(rules) > 0 && !slices.ContainsFunc(rules, func(r AppRule) bool { return !r.Match(a) })
	return hiss.Yes(is && (fact != "app" || a.Device == "")), true
}
