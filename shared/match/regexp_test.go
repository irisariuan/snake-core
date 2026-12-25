package match

import "testing"

func TestCompileRegexp(t *testing.T) {
	for _, bad := range []string{"*.js", "+a", "{2}a", "?a", "a)(?:b", "a)", "(a", `a\`} {
		if _, err := CompileRegexp("", bad); err == nil {
			t.Errorf("%q: taken", bad)
		}
	}
	// The text all branches begin with is still looked for first.
	re, err := CompileRegexp("", "api_key|api_token")
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := re.LiteralPrefix(); p != "api_" {
		t.Errorf("prefix %q", p)
	}
	for _, c := range []struct {
		expr, text string
		want       bool
	}{
		{"^a|b$", "xb", true}, {"^a|b$", "bx", false}, {`^\Qa.b`, "A.b", true}, {`^\Qa.b`, "axb", false},
		{`\Qa\E+$`, "aa", true}, {"", "x", true},
	} {
		if re, err := CompileRegexp("(?i)", c.expr); err != nil || re.MatchString(c.text) != c.want {
			t.Errorf("%q, %q: %v", c.expr, c.text, err)
		}
	}
}
