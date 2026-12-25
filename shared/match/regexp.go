package match

import (
	"regexp"
	"regexp/syntax"
)

// CompileRegexp is regexp.Compile without Go's second, "one pass" program: an
// expression that begins with ^ gets one, which holds a copy of the characters
// that may come next for each of its steps, so that a line of 1 KB can take
// 5 MB. The empty group in front changes nothing else.
func CompileRegexp(flags, expr string) (*regexp.Regexp, error) {
	// By itself first: "*a" and "a)(?:b" are only wrong without the groups.
	if _, err := syntax.Parse(flags+expr, syntax.Perl); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(flags + "(?:)(?:" + expr + ")")
	if err != nil { // a \Q with no end
		return regexp.Compile(flags + "(?:)(?:" + expr + `\E)`)
	}
	return re, nil
}
