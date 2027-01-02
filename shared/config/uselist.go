package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// From version 2.2 of the rules on the text of a policy names its rule lists, and can say
// for whom each one is:
//
//	if app("Slack") {
//	  use list "Work sites"
//	}
//
// Policy.Lists has the same names then, for all that asks which lists a policy has: it is
// made from the text whenever settings are read or checked, so what stands there besides is
// not looked at.

// UnmarshalJSON makes Lists from the text.
func (p *Policy) UnmarshalJSON(data []byte) error {
	type plain Policy
	if err := json.Unmarshal(data, (*plain)(p)); err != nil {
		return err
	}
	if names, ok := UsedLists(p.Domains); ok {
		p.Lists = names
	}
	return nil
}

// IsNewer22: the text is in Hiss, in version 2.2 or a later one.
func IsNewer22(text string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "\n")
	words := strings.Fields(first)
	return IsNewer(text) && len(words) > 1 && words[1] != "2" && words[1] != "2.1"
}

// UsedLists are the rule lists that rules name, each once. ok false: the rules are from
// before version 2.2, where Policy.Lists says it.
func UsedLists(lines []string) (names []string, ok bool) {
	text := hissText(lines)
	if !IsNewer22(text) {
		return nil, false
	}
	for _, u := range hiss.ListUses(text) {
		if !slices.Contains(names, u.Name) {
			names = append(names, u.Name)
		}
	}
	return names, true
}

// RenameLists gives the rule lists that a policy uses other names, by those that they
// have, also in its text.
func (p *Policy) RenameLists(to map[string]string) {
	p.Domains = RenameInRules(p.Domains, to)
	p.Lists = slices.Clone(p.Lists)
	for i, n := range p.Lists {
		if other, ok := to[n]; ok {
			p.Lists[i] = other
		}
	}
}

// RenameInRules is RenameLists for the text alone.
func RenameInRules(lines []string, to map[string]string) []string {
	names, _ := UsedLists(lines)
	if !slices.ContainsFunc(names, func(n string) bool { other, ok := to[n]; return ok && other != n }) {
		return lines
	}
	text := hissText(lines)
	const use = hissHead22 + "\nuse list \"x\""
	for _, u := range slices.Backward(hiss.ListUses(text)) {
		if other, ok := to[u.Name]; ok {
			_, name, _ := strings.Cut(hiss.RenameList(use, "x", other), "use list ")
			text = text[:u.At] + name + text[u.To:]
		}
	}
	return strings.Split(text, "\n")
}

const hissHead22 = "@rules 2.2"

// HissTexts are the texts that a policy in Hiss goes by: its own, then those of its
// lists. Lists are the names of the lists that each one is from, none for the first.
type HissTexts struct {
	All   []string
	Lists [][]string
}

// Compile compiles them together (ruleset.CompileHissLists).
func (t HissTexts) Compile(asn ruleset.ASNPrefixes, have hiss.Extensions) (*ruleset.Rules, []error) {
	return ruleset.CompileHissLists(t.All, t.Lists, asn, have)
}

// CompileText compiles the text of a policy or of a list by itself: a list that it names
// counts as one without rules.
func CompileText(text string, have hiss.Extensions) (*ruleset.Rules, []error) {
	t := HissTexts{[]string{text}, [][]string{nil}}
	names, _ := UsedLists([]string{text})
	for _, n := range names {
		t.All, t.Lists = append(t.All, hissHead22), append(t.Lists, []string{n})
	}
	return t.Compile(nil, have)
}

// HissTexts are those of a policy. Its lists in version 1 are one text, converted; those
// that the policy's text has in different places are one for each. The error is about a
// rule that has no form in Hiss: such a text is not to be used, as the rule may be what
// blocks a site.
func (c *Config) HissTexts(p Policy) (HissTexts, error) {
	out := HissTexts{[]string{hissText(p.Domains)}, [][]string{nil}}
	where := map[string]string{} // the blocks that a list stands in
	if IsNewer22(out.All[0]) {
		for _, u := range hiss.ListUses(out.All[0]) {
			where[u.Name] += fmt.Sprint(" ", u.Block)
		}
	}
	type old struct {
		lines []string
		from  []string // the list of each line
		names []string
	}
	var olds []*old
	in := map[string]*old{}
	for _, n := range p.Lists {
		l, ok := c.List(n)
		switch {
		case !ok:
			continue
		case IsHiss(l.Domains):
			out.All, out.Lists = append(out.All, hissText(l.Domains)), append(out.Lists, []string{n})
			continue
		}
		o := in[where[n]]
		if o == nil {
			o = &old{}
			in[where[n]], olds = o, append(olds, o)
		}
		o.names, o.lines = append(o.names, n), append(o.lines, listLines(l)...)
		for len(o.from) < len(o.lines) {
			o.from = append(o.from, n)
		}
	}
	if len(olds) == 0 {
		return out, nil
	}
	taken := map[string]bool{}
	take := func(text string) {
		for _, d := range hiss.Definitions(text) {
			taken[d.Name] = true
		}
	}
	for _, t := range out.All {
		take(t)
	}
	for _, o := range olds {
		text := ""
		if len(o.lines) > 0 {
			r := converted(o.lines, slices.Sorted(maps.Keys(taken)))
			for _, n := range r.Notes {
				if n.Lost {
					i := min(max(n.Line, 1), len(o.lines)) - 1
					return HissTexts{}, fmt.Errorf("rule list %q: %q has no form in version 2 of the rules: %s", o.from[i], strings.TrimSpace(o.lines[i]), n.Text)
				}
			}
			text = r.Text
			take(text)
		} else if text = hissHead; len(where) == 0 {
			continue
		}
		out.All, out.Lists = append(out.All, text), append(out.Lists, o.names)
	}
	return out, nil
}
