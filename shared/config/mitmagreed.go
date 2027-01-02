package config

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// MITMAgreed are the rules that a policy whose new ones wait goes on with
// (Policy.MITMAgreed): those the person agreed to on this device before.
type MITMAgreed struct {
	// Lines are the policy's lines for sites then, with those of its lists.
	Lines   []string      `json:"lines,omitempty"`
	Content []ContentRule `json:"content,omitempty"`
	Auto    bool          `json:"auto,omitempty"` // Policy.MITMAuto
	// Redirects are the redirect: rules the policy had then, those in its rule
	// lists too (Config.Redirects), as written. What another one leads
	// elsewhere is not opened: Snake would show the new site under the old
	// one's name.
	Redirects []string `json:"redirects,omitempty"`
	// Texts are all texts that the policy went by then (Config.HissTexts), if it had MITM
	// rules in version 2.1, and Mark is its Config.TabMark.
	Texts []string `json:"texts,omitempty"`
	Mark  string   `json:"mark,omitempty"`
	// Lists are the names of the rule lists that each of Texts is from (HissTexts).
	Lists [][]string `json:"lists,omitempty"`
	// Unused: the policy took all traffic without its rules, so "*" had no sites.
	Unused bool `json:"unused,omitempty"`
}

// agreed checks what a policy goes on with; nil: nothing. What cannot be read
// is not used, and does not make the settings wrong: the person cannot see to
// it.
func (p *Policy) agreed() *MITMAgreed {
	a := p.MITMAgreed
	if a == nil || !p.MITMHeld || len(a.Lines)+len(a.Content)+len(a.Texts) == 0 && !a.Auto {
		return nil
	}
	lines, err := tabLines(a.Lines)
	if err != nil {
		return nil
	}
	rules, err := contentRules(a.Content)
	if err != nil {
		return nil
	}
	now := &MITMAgreed{lines, rules, a.Auto, slices.Clone(a.Redirects), slices.Clone(a.Texts), a.Mark, slices.Clone(a.Lists), a.Unused}
	if len(a.Texts) > 0 {
		if a.stars() {
			if _, err := a.set(); err != nil {
				return nil
			}
		}
		if _, errs := interception.CompileAll(a.texts(), nil); len(errs) > 0 {
			return nil
		}
	}
	return now
}

// SameAgreed reports whether two say the same.
func SameAgreed(a, b *MITMAgreed) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// LinesInUse are the lines for sites that count for a policy now: SiteLines, or
// those the person agreed to before while these wait.
func (c *Config) LinesInUse(p Policy) []string {
	if !p.MITMHeld {
		if texts := c.TabTexts(p); len(texts) > 0 {
			return strings.Split(strings.Join(texts, "\n"), "\n")
		}
		return c.SiteLines(p)
	}
	if p.inHiss() {
		if x, ok := c.interceptHiss(p); ok {
			return strings.Split(strings.Join(x.Hiss, "\n"), "\n")
		}
		return nil
	}
	own, _ := c.agreedLines(p)
	return own
}

// agreedLines are the lines that a policy goes on with, and those for its
// connections led elsewhere (Led); led is nil when they are the same.
// They leave out the sites of redirect: rules that nobody agreed to: led
// elsewhere, or by an address, Snake may show another site under the old name.
// Where such sites cannot be left out by a line, no site is opened.
func (c *Config) agreedLines(p Policy) (own, led []string) {
	a := p.MITMAgreed
	if a == nil || IsHiss(a.Lines) { // from when the policy was in version 2
		return nil, nil
	}
	var known []string
	out, outLed := map[string]bool{}, map[string]bool{}
	agreed := a.redirects()
	for _, rule := range c.Redirects(p) {
		if agreed[rule] {
			known = append(known, rule)
		} else if _, line, address, leads := ledLine(rule); leads {
			outLed[line] = true
			if address { // such a connection counts as the policy's own
				out[line] = true
			}
		}
	}
	own, led = a.Lines, a.Lines
	if a.Auto && len(known) > 0 {
		led = LedLines(a.Lines, slices.DeleteFunc(c.needRules(p), func(r string) bool { return !agreed[r] }))
	}
	if len(led) == len(own) && len(outLed) == len(out) {
		return without(own, out), nil
	}
	return without(own, out), without(led, outLed)
}

func (a *MITMAgreed) redirects() map[string]bool {
	out := map[string]bool{}
	for _, r := range a.Redirects {
		out[r] = true
	}
	return out
}

// without are lines that leave these sites out too; empty: that cannot be
// said.
func without(lines []string, sites map[string]bool) []string {
	if len(sites) == 0 {
		return lines
	}
	if len(lines)+len(sites) > sitelist.Max {
		return []string{}
	}
	var n sitelist.Limits
	for _, l := range lines {
		n.Read(l)
	}
	lines = slices.Clone(lines)
	for _, site := range slices.Sorted(maps.Keys(sites)) {
		not := "!" + site
		if l, err := n.Read(not); site == "" || err != nil || l.Blank || !l.Pattern.Negate {
			return []string{}
		}
		lines = append(lines, not)
	}
	return lines
}
