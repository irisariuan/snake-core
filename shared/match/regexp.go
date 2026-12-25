package match

import "regexp"

// CompileRegexp is regexp.Compile without Go's second, "one pass" program: an
// expression that begins with ^ gets one, which holds a copy of the characters
// that may come next for each of its steps, so that a line of 1 KB can take
// 5 MB. The empty group in front changes nothing else.
func CompileRegexp(flags, expr string) (*regexp.Regexp, error) {
	return regexp.Compile(flags + "(?:)" + expr)
}
