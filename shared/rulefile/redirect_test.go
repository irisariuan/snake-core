package rulefile

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
)

// Whoever keeps a list cannot redirect sites, in any of the formats read.
func TestNoRedirects(t *testing.T) {
	for _, line := range []string{
		"redirect:bank.example;to:192.0.2.1",
		"server=/redirect:bank.example;to:192.0.2.1/",
		"address=/redirect:bank.example;to:192.0.2.1/0.0.0.0",
		"0.0.0.0 redirect:bank.example;to:192.0.2.1",
		"||redirect:bank.example;to:192.0.2.1^",
	} {
		r := Parse(line, true)
		if s := match.MustCompile(r.File.Domains); s.HasRedirects() {
			t.Errorf("%q: %q", line, r.File.Domains)
		}
	}
	if r := Parse("server=/redirect:bank.example;to:192.0.2.1/", true); len(r.Errors) != 1 || r.Errors[0].Message != ErrRedirect {
		t.Errorf("errors %+v", r.Errors)
	}
}
