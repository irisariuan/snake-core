package config

import (
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// NotYet says what rules in version 2.1 say that Snake does not carry out yet: a rule
// that is taken and does nothing would be worse than one that is refused. set is what
// text was compiled to, for the place where it stands.
func NotYet(text string, set *hiss.Set, place *hiss.Place) error {
	if err := elsewhere(text, place); err != nil {
		return err
	}
	return notDone(set)
}

// elsewhere says that rules stand where they are not read.
func elsewhere(text string, place *hiss.Place) error {
	if !IsNewer(text) {
		return nil
	}
	// As a mistake in the text, so that settings that have it already can be used.
	all := func(what string) error {
		return &hiss.Error{End: len(strings.SplitAfterN(text, "\n", 2)[0]), Text: what}
	}
	if place == hiss.Interception {
		if other, errs := hiss.Compile(text, hiss.Connections); len(other.Rules)+len(errs) > 0 {
			return all("in the MITM tab, version 2.1 needs the line @place mitm below @rules 2.1, and no other rules")
		}
	} else if other, errs := hiss.Compile(text, hiss.Interception); len(other.Rules)+len(errs) > 0 {
		return all("rules for the MITM tab cannot stand among a policy's other rules yet: write them in the MITM tab")
	}
	return nil
}

// notDone is NotYet for a text of which all rules are for the place where they stand.
func notDone(set *hiss.Set) error {
	for _, r := range set.Rules {
		wrong := func(what string) error { return &hiss.Error{Pos: r.Pos, End: r.End, Text: what} }
		if d := r.Does("redirect"); d != nil {
			if to, port := d.Leads(); len(to) > 1 || port != 0 {
				return wrong("redirect(...) cannot have a port or else here yet")
			}
		}
		if slices.ContainsFunc(r.Do, func(d *hiss.Do) bool { return d.After != nil && d.After.Name == "run" }) {
			return wrong("then cannot stand behind run(...) yet")
		}
		if r.Trigger == "join" || r.Trigger == "leave" {
			if len(ruleset.Turns(&hiss.Set{Rules: []*hiss.Rule{r}})) > 0 {
				return wrong("a change of the network cannot turn policies on or off yet")
			}
		}
	}
	return nil
}

// IsNewer: the text is in Hiss, in version 2.1 or a later one.
func IsNewer(text string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "\n")
	return hiss.Headed(first) && !slices.Equal(strings.Fields(first), []string{"@rules", "2"})
}
