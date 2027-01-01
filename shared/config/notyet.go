package config

import (
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
)

// NotYet says what rules in version 2.1 say that Snake does not carry out yet: a rule
// that is taken and does nothing would be worse than one that is refused. set is what
// text was compiled to, for the place where it stands.
func NotYet(text string, set *hiss.Set, place *hiss.Place) error {
	if place == hiss.Interception {
		if err := elsewhere(text); err != nil {
			return err
		}
	}
	return notDone(set)
}

// elsewhere says that rules stand in a MITM tab where they are not read.
func elsewhere(text string) error {
	if !IsNewer(text) {
		return nil
	}
	// As a mistake in the text, so that settings that have it already can be used.
	all := func(what string) error {
		return &hiss.Error{End: len(strings.SplitAfterN(text, "\n", 2)[0]), Text: what}
	}
	if hasRules(text, hiss.Connections) {
		return all("in the MITM tab, version 2.1 needs the line @place mitm below @rules 2.1, and no other rules")
	}
	return nil
}

// notDone is NotYet for a text of which all rules are for the place where they stand.
func notDone(set *hiss.Set) error {
	for _, r := range set.Rules {
		wrong := func(what string) error { return &hiss.Error{Pos: r.Pos, End: r.End, Text: what} }
		if slices.ContainsFunc(r.Do, func(d *hiss.Do) bool { return d.After != nil && d.After.Name == "run" }) {
			return wrong("then cannot stand behind run(...) yet")
		}
	}
	return nil
}

// IsNewer: the text is in Hiss, in version 2.1 or a later one.
func IsNewer(text string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "\n")
	return hiss.Headed(first) && !slices.Equal(strings.Fields(first), []string{"@rules", "2"})
}
