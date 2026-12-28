package config

import (
	"encoding/json"
	"slices"

	"github.com/irisariuan/snake-core/shared/sitelist"
)

// MITMAgreed are the rules that a policy whose new ones wait goes on with
// (Policy.MITMAgreed): those the person agreed to on this device before.
type MITMAgreed struct {
	// Lines are the policy's lines for sites then, with those of its lists.
	Lines   []string      `json:"lines,omitempty"`
	Content []ContentRule `json:"content,omitempty"`
	Auto    bool          `json:"auto,omitempty"` // Policy.MITMAuto
	// Redirects are the redirect: rules the policy had then, as written. What
	// another one leads elsewhere is not opened: Snake would show the new site
	// under the old one's name.
	Redirects []string `json:"redirects,omitempty"`
}

// agreed checks what a policy goes on with; nil: nothing. What cannot be read
// is not used, and does not make the settings wrong: the person cannot see to
// it.
func (p *Policy) agreed() *MITMAgreed {
	a := p.MITMAgreed
	if a == nil || !p.MITMHeld || len(a.Lines)+len(a.Content) == 0 && !a.Auto {
		return nil
	}
	lines, err := siteLines(a.Lines)
	if err != nil {
		return nil
	}
	rules, err := contentRules(a.Content)
	if err != nil {
		return nil
	}
	return &MITMAgreed{lines, rules, a.Auto, slices.Clone(a.Redirects)}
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
	switch {
	case !p.MITMHeld:
		return c.SiteLines(p)
	case p.MITMAgreed != nil:
		return p.MITMAgreed.Lines
	}
	return nil
}

// agreedLedLines is ledLines for a policy that goes on with what was agreed
// to: nil when nothing is different for the connections led elsewhere, empty
// when none of them may be opened.
func (c *Config) agreedLedLines(p Policy) []string {
	a := p.MITMAgreed
	isNew := func(rule string) bool { return !slices.Contains(a.Redirects, rule) }
	var out []string
	if a.Auto {
		out = LedLines(a.Lines, slices.DeleteFunc(c.needRules(p), isNew))
	} else {
		out = slices.Clone(a.Lines)
	}
	seen := map[string]bool{}
	for _, rule := range slices.DeleteFunc(c.Redirects(p), func(r string) bool { return !isNew(r) }) {
		_, line, needs := needLine(rule)
		if !needs || seen[line] {
			continue
		}
		seen[line] = true
		not := "!" + line
		if l, err := sitelist.Read(not); line == "" || err != nil || l.Blank || !l.Pattern.Negate || len(out) >= sitelist.Max {
			return []string{} // it cannot be told which ones it leads
		}
		out = append(out, not)
	}
	if len(out) == len(a.Lines) {
		return nil
	}
	return out
}
