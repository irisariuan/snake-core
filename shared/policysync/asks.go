package policysync

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss/match"
)

// asksFor finds the rules that name an extension: site rules ask it, and
// interception lines run it.
type asksFor struct {
	name      string
	rule, run *regexp.Regexp
}

// space is each sign that the core takes for one between words.
const space = `[\s\v\p{Z}\x{85}]*`

func asks(name string) asksFor {
	n := regexp.QuoteMeta(name)
	return asksFor{
		name: match.ExtensionKey(name),
		rule: regexp.MustCompile(`(?i)extension(?:` + space + `\[[^\]]*\])?` + space + `:` + space + `(` + n + `)`),
		run:  regexp.MustCompile(`(?i);` + space + `run:` + space + `["']?` + n),
	}
}

// in says whether a policy of the document does.
func (a asksFor) in(d *Doc) bool {
	return slices.ContainsFunc(d.Policies, func(p Fields) bool { return a.any(p.texts("domains"), p.texts("mitm")) })
}

func (a asksFor) uses(p config.Policy) bool { return a.any(p.Domains, p.MITM) }

func (a asksFor) any(sites, lines []string) bool {
	if config.IsHiss(sites) {
		names := config.ExtensionsIn(sites)
		if config.IsNewer(strings.Join(sites, "\n")) { // the MITM rules stand there too
			names = append(names, config.TabExtensions(sites)...)
		}
		if slices.ContainsFunc(names, func(n string) bool { return match.ExtensionKey(n) == a.name }) {
			return true
		}
		sites = nil
	}
	if config.IsHiss(lines) {
		if slices.ContainsFunc(config.TabExtensions(lines), func(n string) bool { return match.ExtensionKey(n) == a.name }) {
			return true
		}
		lines = nil
	}
	return slices.ContainsFunc(sites, func(l string) bool { return found(a.rule, l, true) }) ||
		slices.ContainsFunc(lines, func(l string) bool { return found(a.run, l, false) })
}

// found says whether the line has a match that is not a part of a longer
// word.
func found(r *regexp.Regexp, line string, front bool) bool {
	// Most lines are plain names of sites.
	if !strings.Contains(line, ":") {
		return false
	}
	for at := 0; at < len(line); {
		m := r.FindStringIndex(line[at:])
		if m == nil {
			return false
		}
		if isWhole(line, at+m[0], at+m[1], front) {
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

// renamed is the site rule with another name for the extension.
func (a asksFor) renamed(line, name string) string {
	var out strings.Builder
	at := 0
	for at < len(line) {
		m := a.rule.FindStringSubmatchIndex(line[at:])
		if m == nil {
			break
		}
		if rest := line[at:]; isWhole(line, at+m[0], at+m[1], true) {
			out.WriteString(rest[:m[2]] + name)
			at += m[1]
		} else {
			_, n := utf8.DecodeRuneInString(rest[m[0]:])
			out.WriteString(rest[:m[0]+n])
			at += m[0] + n
		}
	}
	return out.String() + line[at:]
}

// isWhole: from and to are not within a longer word.
func isWhole(line string, from, to int, front bool) bool {
	before, _ := utf8.DecodeLastRuneInString(line[:from])
	after, _ := utf8.DecodeRuneInString(line[to:])
	return (!front || from == 0 || !inName(before)) && (to == len(line) || !inName(after))
}
