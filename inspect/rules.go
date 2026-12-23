// Package inspect matches and edits the content of HTTP messages of
// intercepted connections (package mitm): the request's address, headers
// and bodies, in each direction, against the content rules
// (config.MITM.Rules), and keeps the traffic for the live viewer. It is the
// router's package internal/inspect (snake).
//
// Bodies are matched as a stream. A stage keeps the end of what it has
// seen (the hold) until more arrives, so a match that lies across two
// chunks is found. A match longer than the hold that also crosses a chunk
// boundary is missed; the hold is four times a plain pattern's length
// (at least 256 bytes) and 4 KB for a regular expression.
//
// So a rule that replaces also keeps the hold back from the app: of an
// answer that is a live stream, the newest bytes arrive with the next ones.
package inspect

import (
	"regexp"

	"github.com/irisariuan/snake-core/config"
)

// ScanLimit is how much of a body (decompressed) is matched; the rest
// passes unmatched.
const ScanLimit = 1 << 20

const regexHold = 4096

// Rule is a compiled content rule.
type Rule struct {
	config.ContentRule
	Index int // position in the list, from 1
	re    *regexp.Regexp
	apps  []config.AppRule
	hold  int
	// plain is the pattern in lower case when it is plain ASCII text: a
	// stream is then searched without the regular expression engine.
	plain []byte
}

// Label names the rule for the viewer.
func (r *Rule) Label() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Pattern
}

// Set is the content rules that are on.
type Set struct{ Rules []*Rule }

// Compile compiles the rules that are on. Those that do not compile are
// left out (validation refuses them at save). nil: there are none.
func Compile(rules []config.ContentRule) *Set {
	s := &Set{}
	for i, r := range rules {
		if r.Disabled {
			continue
		}
		re, err := r.Regexp()
		if err != nil || re.MatchString("") {
			continue
		}
		hold := regexHold
		if !r.Regex {
			hold = max(4*len(r.Pattern), 256)
		}
		apps, err := r.AppRules()
		if err != nil {
			continue
		}
		cr := &Rule{apps: apps, ContentRule: r, Index: i + 1, re: re, hold: hold}
		if !r.Regex && isASCII(r.Pattern) {
			cr.plain = lowerASCII(nil, []byte(r.Pattern))
		}
		s.Rules = append(s.Rules, cr)
	}
	if len(s.Rules) == 0 {
		return nil
	}
	return s
}

// For is the rules for an app's connections to a site; nil: there are none.
func (s *Set) For(app config.App, site string) *Set {
	if s == nil {
		return nil
	}
	var out []*Rule
	for _, r := range s.Rules {
		if r.Covers(site) && r.coversApp(app) {
			out = append(out, r)
		}
	}
	if out == nil {
		return nil
	}
	return &Set{out}
}

func (r *Rule) coversApp(app config.App) bool {
	for _, a := range r.apps {
		if a.Match(app) {
			return true
		}
	}
	return len(r.apps) == 0
}

// pick returns the set's rules for a request to a site (its path without
// the query), direction and place, in order.
func (s *Set) pick(name, path, direction, where string) []*Rule {
	if s == nil {
		return nil
	}
	var out []*Rule
	for _, r := range s.Rules {
		if r.Direction == direction && r.Where == where && r.CoversPath(name, path) {
			out = append(out, r)
		}
	}
	return out
}

// expand returns what replaces one match.
func (r *Rule) expand(dst, src []byte, loc []int) []byte {
	if !r.Regex {
		return append(dst, r.Replace...)
	}
	return r.re.Expand(dst, []byte(r.Replace), src, loc)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
