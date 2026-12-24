package match

import "testing"

func TestRenameExtension(t *testing.T) {
	for rule, want := range map[string]string{
		"extension:a":                             "extension:new",
		" extension : a ;is:a # a: a":             " extension : new ;is:a # a: a",
		"extension[onfail=block]:a;is:a":          "extension[onfail=block]:new;is:a",
		"Extension [ onfail = block ] : a # [a]:": "Extension [ onfail = block ] : new # [a]:",
		"extension:a # [b]:c":                     "extension:new # [b]:c",
		"extension:b":                             "extension:b",
		"extension:a;x":                           "extension:a;x",
		"a":                                       "a",
		"drop:a":                                  "drop:a",
	} {
		if got := RenameExtension(rule, func(n string) string {
			if n == "a" {
				return "new"
			}
			return n
		}); got != want {
			t.Errorf("%q: %q, want %q", rule, got, want)
		}
	}
}
