package policysync

import (
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"
)

// asksFor finds the rules that name an extension: site rules ask it, and
// interception lines run it.
type asksFor struct{ rule, run *regexp.Regexp }

func asks(name string) asksFor {
	n := regexp.QuoteMeta(name)
	return asksFor{
		rule: regexp.MustCompile(`(?i)extension(?:\s*\[[^\]]*\])?\s*:\s*` + n),
		run:  regexp.MustCompile(`(?i);\s*run:\s*["']?` + n),
	}
}

// in says whether a policy of the document does.
func (a asksFor) in(d *Doc) bool {
	return slices.ContainsFunc(d.Policies, func(p Fields) bool {
		return slices.ContainsFunc(p.texts("domains"), func(l string) bool { return found(a.rule, l, true) }) ||
			slices.ContainsFunc(p.texts("mitm"), func(l string) bool { return found(a.run, l, false) })
	})
}

// found says whether the line has a match that is not a part of a longer
// word.
func found(r *regexp.Regexp, line string, front bool) bool {
	for at := 0; at < len(line); {
		m := r.FindStringIndex(line[at:])
		if m == nil {
			return false
		}
		before, _ := utf8.DecodeLastRuneInString(line[:at+m[0]])
		after, _ := utf8.DecodeRuneInString(line[at+m[1]:])
		if (!front || at+m[0] == 0 || !inName(before)) && (at+m[1] == len(line) || !inName(after)) {
			return true
		}
		_, n := utf8.DecodeRuneInString(line[at+m[0]:])
		at += m[0] + n
	}
	return false
}

func inName(r rune) bool {
	return r == '.' || r == '-' || unicode.In(r, unicode.L, unicode.M, unicode.Nd, unicode.Nl, unicode.Pc, unicode.Other_Alphabetic, unicode.Join_Control)
}
