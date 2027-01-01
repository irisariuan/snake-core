package config

import (
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
)

// Elsewhere says that rules stand in a MITM tab where they are not read.
func Elsewhere(text string) error {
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

// IsNewer: the text is in Hiss, in version 2.1 or a later one.
func IsNewer(text string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")), "\n")
	return hiss.Headed(first) && !slices.Equal(strings.Fields(first), []string{"@rules", "2"})
}
