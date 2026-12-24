package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/ruleset"
)

// AppSite is a site rule for one app only, a line among a policy's
// Domains:
//
//	app[tag=safari]:youtube.com          the apps tagged safari in the policy's Apps
//	app:(name:curl):cidr:192.0.2.0/24    the app the rule in brackets matches
//
// After the app comes any rule for a site, address or network: a plain
// one, or one with !, drop: or session: (not if: and route:). The app
// need not be among the policy's Apps.
type AppSite struct {
	Raw string
	// Tag is the tag, in lower case; "" when App is the app.
	Tag string
	App AppRule
	// The rule: one of these.
	Domain string // a rule line in the router's format
	ASN    int
	CIDR   string
}

// Prefix is the part before the rule, the same for the same app.
func (s AppSite) Prefix() string {
	if s.Tag != "" {
		return "app[tag=" + s.Tag + "]:"
	}
	return "app:(" + s.App.Raw + "):"
}

// UnknownTag is the error for a tag no app of the policy has.
func UnknownTag(tag string) error {
	return fmt.Errorf("no app has the tag %q; give it to one in the Apps box, such as app[tag=%s;route=false]:/Applications/Safari.app", tag, tag)
}

// SplitAppSites takes the site rules for one app out of rule lines.
func SplitAppSites(lines []string) (plain []string, scoped []AppSite, err error) {
	for _, l := range lines {
		if !IsAppSite(l) {
			plain = append(plain, l)
			continue
		}
		s, e := ParseAppSite(l)
		if e != nil {
			if err == nil {
				err = fmt.Errorf("rule %q: %w", strings.TrimSpace(l), e)
			}
			continue
		}
		scoped = append(scoped, s)
	}
	return plain, scoped, err
}

// IsAppSite reports whether a line of site rules is for one app: it
// starts with app[ or app:( (or with ! before that, which is an error).
func IsAppSite(line string) bool {
	_, ok := cutApp(strings.TrimPrefix(strings.TrimSpace(line), "!"))
	return ok
}

// cutApp returns what follows the word app of a site rule for one app. A name
// with a choice of letters (app[ab]*.example.com) is a plain rule.
func cutApp(s string) (string, bool) {
	if len(s) < 4 || !strings.EqualFold(s[:3], "app") {
		return "", false
	}
	if s[3] == '[' {
		in, after, _ := strings.Cut(s[4:], "]")
		name := after != "" && strings.IndexByte("*?.-[", after[0]) >= 0 && !strings.Contains(in, "=")
		return s[3:], !name
	}
	if s[3] == ':' && strings.HasPrefix(strings.TrimLeft(s[4:], " \t"), "(") {
		return s[3:], true
	}
	return "", false
}

// AppSiteRule finds where the rule after the app starts: the byte offset
// into line, or an error when the part before it is not complete.
func AppSiteRule(line string) (int, error) {
	lead := len(line) - len(strings.TrimLeft(line, " \t"))
	s := line[lead:]
	if strings.HasPrefix(s, "!") {
		return 0, errors.New("put the ! before the site, such as app[tag=safari]:!example.com")
	}
	rest, ok := cutApp(s)
	if !ok {
		return 0, errors.New("not a rule for one app")
	}
	at := lead + 3
	if rest[0] == '[' {
		i := strings.Index(rest, "]")
		if i < 0 {
			return 0, errors.New("a ] is missing, such as app[tag=safari]:example.com")
		}
		if i+1 >= len(rest) || rest[i+1] != ':' {
			return 0, errors.New("a : is missing after ], such as app[tag=safari]:example.com")
		}
		at += i + 2
	} else {
		i := strings.IndexByte(rest, '(')
		n := closing(rest[i:])
		if n < 0 {
			return 0, errors.New("a ) is missing, such as app:(name:curl):example.com")
		}
		i += n + 1
		if i >= len(rest) || rest[i] != ':' {
			return 0, errors.New("a : is missing after ), such as app:(name:curl):example.com")
		}
		at += i + 1
	}
	return at, nil
}

// closing returns the index of the bracket that closes the one s starts
// with, or -1. Brackets inside (Program Files (x86), a regular
// expression) come in pairs.
func closing(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// ParseAppSite parses a site rule for one app.
func ParseAppSite(line string) (AppSite, error) {
	line = strings.TrimSpace(line)
	at, err := AppSiteRule(line)
	if err != nil {
		return AppSite{Raw: line}, err
	}
	s := AppSite{Raw: line}
	if line[3] == '[' {
		o, _, _, err := cutOptions(line[3:])
		switch {
		case err != nil:
			return s, err
		case o.route != "":
			return s, errors.New("route= goes on the app's line in the Apps box")
		case o.tag == "":
			return s, errors.New("name the app by its tag, such as app[tag=safari]:example.com")
		}
		s.Tag = o.tag
	} else {
		in := line[strings.IndexByte(line, '(')+1 : at-2]
		if OptionsEnd(in) > 0 {
			return s, errors.New("an app in brackets takes no options")
		}
		if s.App, err = parseAppRule(in); err != nil {
			return s, err
		}
	}
	rule := match.StripComment(line[at:])
	if rule == "" {
		return s, errors.New("write a site or an address after the app, such as " + line[:at] + "example.com")
	}
	if match.IsRoute(rule) {
		return s, errors.New("if: and route: rules cannot be for one app")
	}
	if match.IsExtension(rule) {
		return s, errors.New("extension: rules cannot be for one app: the extension is told which app it is")
	}
	if len(match.Group([]string{rule, "x"})) == 1 {
		return s, errors.New("a rule for one app stands on one line: its brackets are not closed")
	}
	lo := strings.ToLower(rule)
	switch {
	case strings.HasPrefix(lo, "asn:"):
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(rule[4:])), "AS"))
		if err != nil || n <= 0 {
			return s, errors.New("a network number, such as asn:13335")
		}
		s.ASN = n
		return s, nil
	case strings.HasPrefix(lo, "cidr:"), strings.HasPrefix(lo, "ip:"):
		p, err := ruleset.ParsePrefix(rule[strings.IndexByte(rule, ':')+1:])
		if err != nil {
			return s, err
		}
		s.CIDR = p.String()
		return s, nil
	}
	if p, err := ruleset.ParsePrefix(rule); err == nil {
		s.CIDR = p.String()
		return s, nil
	}
	if _, ok, err := ruleset.ExcludedAddress(rule); ok {
		s.Domain = rule
		return s, err
	}
	set, errs := match.Compile([]string{rule})
	if len(errs) > 0 {
		return s, errors.New(errs[0].Error)
	}
	if len(set.Steps) > 0 {
		return s, errors.New("drop with a time cannot be for one app; write drop: alone")
	}
	if len(set.DropASNs) > 0 {
		return s, errors.New("network numbers cannot be dropped for one app yet; use drop:cidr: ranges")
	}
	s.Domain = rule
	return s, nil
}

// AppText tells the two kinds of line that start with app[ apart where
// they share one text (a phone's single rules box): line is the app's
// own when it says route=, or a path or a word such as name: follows
// the options; else it is a site rule for the app.
func AppText(line string) bool {
	rest, ok := cutApp(strings.TrimSpace(line))
	if !ok {
		return true
	}
	if rest[0] == ':' {
		_, err := AppSiteRule(line)
		return err != nil
	}
	end := OptionsEnd(rest)
	if end == 0 {
		return false
	}
	for _, f := range strings.FieldsFunc(rest[1:end-2], func(r rune) bool { return r == ';' || r == ',' }) {
		k, _, _ := strings.Cut(f, "=")
		if strings.EqualFold(strings.TrimSpace(k), "route") {
			return true
		}
	}
	v := strings.ToLower(strings.TrimSpace(rest[end:]))
	if isPath(v) {
		return true
	}
	// Without its end, children[ may still become children[depth=1]:. With
	// another one it is a site's wildcard (children[0-9].example.com).
	if ChildrenEnd(v) > 0 || strings.HasPrefix(v, "children[") && !strings.Contains(v, "]") {
		return true
	}
	for _, k := range []string{"folder:", "exact:", "where:", "name:", "id:", "pid:", "path:", "device:", "group:"} {
		if strings.HasPrefix(v, k) {
			return true
		}
	}
	return false
}

// CheckLeftOut checks the rule of an app a policy leaves out.
func CheckLeftOut(raw string) error {
	r, err := ParseApp(raw)
	if err != nil {
		return err
	}
	if r.hasOptions() {
		return fmt.Errorf("app rule %q: an app the policy leaves out takes no options", raw)
	}
	return nil
}

func (r AppRule) hasOptions() bool {
	_, _, ok, _ := cutOptions(r.Raw)
	return ok
}

// appOptions are the options of an app rule or of a site rule for one
// app.
type appOptions struct {
	tag   string // in lower case
	route string // "true", "false" or "" when not written
}

// OptionsEnd returns the length of the options an app rule starts with,
// with their brackets and colon ([tag=safari]:), or 0 when it has none.
// They need not be right.
func OptionsEnd(s string) int {
	if !strings.HasPrefix(s, "[") {
		return 0
	}
	if i := strings.IndexByte(s, ']'); i >= 0 && i+1 < len(s) && s[i+1] == ':' {
		return i + 2
	}
	return 0
}

// ChildrenEnd returns the length of the children: or children[...]: an app
// rule (without its own options) starts with, or 0 when it has none. The
// options need not be right.
func ChildrenEnd(s string) int {
	const word = "children"
	if len(s) <= len(word) || !strings.EqualFold(s[:len(word)], word) {
		return 0
	}
	if s[len(word)] == ':' {
		return len(word) + 1
	}
	if n := OptionsEnd(s[len(word):]); n > 0 {
		return len(word) + n
	}
	return 0
}

// misspeltDepth: a depth that does not end with ]:, or not in brackets
// right after children. It would pass for a program's name.
var misspeltDepth = regexp.MustCompile(`(?i)^children\s*[\[(]\s*depth\s*=`)

// cutChildren reads the children: an app rule starts with, and its depth
// (0: no limit). ok is false when it has none.
func cutChildren(s string) (depth int, rest string, ok bool, err error) {
	const open = "children["
	end := ChildrenEnd(s)
	if end == 0 {
		if misspeltDepth.MatchString(s) {
			return 0, "", true, errors.New("write the depth as in children[depth=3]:")
		}
		return 0, s, false, nil
	}
	rest = strings.TrimSpace(s[end:])
	switch n := ChildrenEnd(rest); {
	case n > 0 && (s[end-2] == ']' || rest[n-2] == ']'):
		return 0, rest, true, errors.New("write children once, as in children[depth=3]:")
	case s[end-2] == ']' && OptionsEnd(rest) > 0:
		return 0, rest, true, errors.New("the options of app come before children, as in app[tag=dev]:children[depth=3]:")
	case misspeltDepth.MatchString(rest) || misspeltDepth.MatchString("children"+rest):
		return 0, rest, true, errors.New("write the depth as in children[depth=3]:")
	}
	if s[len(open)-1] == ':' {
		return 0, rest, true, nil
	}
	for _, f := range strings.FieldsFunc(s[len(open):end-2], func(r rune) bool { return r == ';' || r == ',' }) {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		k, v, _ := strings.Cut(f, "=")
		if !strings.EqualFold(strings.TrimSpace(k), "depth") {
			return 0, rest, true, fmt.Errorf("children: has no option %q; there is depth=", f)
		}
		if depth != 0 {
			return 0, rest, true, errors.New("depth= is written twice")
		}
		// ParseUint: no sign.
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 31)
		if err != nil || n == 0 {
			return 0, rest, true, errors.New("depth is a whole number from 1; for no limit write children: alone")
		}
		depth = int(n)
	}
	if depth == 0 {
		return 0, rest, true, errors.New("write depth= and a number between [ and ], such as children[depth=3]:")
	}
	return depth, rest, true, nil
}

// cutOptions reads the options an app rule starts with. ok is false when
// it has none: a name rule may start with [ too ([Cc]hrome).
func cutOptions(s string) (o appOptions, rest string, ok bool, err error) {
	end := OptionsEnd(s)
	if end == 0 {
		if strings.HasPrefix(s, "[") {
			in := strings.ToLower(strings.TrimLeft(s[1:], " \t"))
			for _, k := range []string{"tag", "route"} {
				if v, found := strings.CutPrefix(in, k); found && strings.HasPrefix(strings.TrimLeft(v, " \t"), "=") {
					return o, "", true, errors.New("end the options with ]: as in [tag=safari]:")
				}
			}
		}
		return o, s, false, nil
	}
	rest = strings.TrimSpace(s[end:])
	for _, f := range strings.FieldsFunc(s[1:end-2], func(r rune) bool { return r == ';' || r == ',' }) {
		if strings.TrimSpace(f) == "" {
			continue
		}
		k, v, _ := strings.Cut(f, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		switch k {
		case "tag":
			if v == "" || strings.ContainsAny(v, "[]():=#\"") {
				return o, rest, true, errors.New("a tag is a plain name, such as tag=safari")
			}
			if o.tag != "" {
				return o, rest, true, errors.New("one tag for each app line")
			}
			o.tag = v
		case "route":
			switch v {
			case "true", "1":
				v = "true"
			case "false", "0":
				v = "false"
			default:
				return o, rest, true, errors.New("route is true or false")
			}
			if o.route != "" {
				return o, rest, true, errors.New("route= is written twice")
			}
			o.route = v
		default:
			return o, rest, true, fmt.Errorf("no option %q; there are tag= and route=", strings.TrimSpace(f))
		}
	}
	if o.tag == "" && o.route == "" {
		return o, rest, true, errors.New("write an option between [ and ], such as tag=safari")
	}
	if o.route == "false" && o.tag == "" {
		return o, rest, true, errors.New("with route=false the app also needs a tag= for the Sites box to use")
	}
	return o, rest, true, nil
}
