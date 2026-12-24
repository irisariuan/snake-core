package match

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Extension rules ask an extension, a script of the person's own (package
// extension), about a connection:
//
//	extension:work-hours
//	extension:sorter;is:games
//	extension[onfail=block]:guard
//
// The policy takes the connection when the extension says yes or, with ;is:,
// when its answer is that word. The answer "block" blocks it. Exclusions (!)
// and drop: rules come first, and what they decide is not asked about.
//
// An extension can fail to answer. Then whoever decides takes the more
// protected of the two ways (package decide); with onfail=block the connection
// is blocked.

// Script is the kind of an extension: rule: Value is the extension's name.
const Script Kind = "extension"

const extensionExample = "extension:NAME or extension:NAME;is:WORD"

var (
	extensionRe = regexp.MustCompile(`(?i)^extension\s*[:\[]`)
	isRe        = regexp.MustCompile(`(?i)^is\s*:`)
	extName     = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{M}\p{N}._-]*$`)
)

// CheckExtensionName says what is wrong with the name of an extension. A name
// stands in rules, so it has none of the signs that have a meaning there.
func CheckExtensionName(name string) error {
	switch {
	case name == "":
		return errors.New("an extension needs a name")
	case len(name) > 64:
		return errors.New("the name of an extension is too long")
	case !extName.MatchString(name):
		return errors.New("the name of an extension has only letters, digits, dots, - and _")
	}
	return nil
}

// ExtensionKey is what names of extensions are compared by: they are the same
// in upper and lower case.
func ExtensionKey(name string) string { return strings.ToLower(name) }

// IsExtension reports whether a rule is an extension: rule, also a wrong one.
func IsExtension(s string) bool {
	return extensionRe.MatchString(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "!")))
}

// Extensions lists the extensions that rules name, each once, as it is written
// in the first of them.
func Extensions(rules []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rules {
		if !IsExtension(r) {
			continue
		}
		if p, err := Parse(r); err == nil && !seen[ExtensionKey(p.Value)] {
			seen[ExtensionKey(p.Value)] = true
			out = append(out, p.Value)
		}
	}
	return out
}

// RenameExtension is the rule with the name that to gives for its extension;
// any other line stays as it is, also a wrong one.
func RenameExtension(rule string, to func(name string) string) string {
	if !IsExtension(rule) {
		return rule
	}
	p, err := Parse(rule)
	if err != nil || p.Kind != Script {
		return rule
	}
	name := to(p.Value)
	if name == p.Value {
		return rule
	}
	// The name is behind the first colon that is not in the options.
	at := 0
	if open, end := strings.Index(rule, "["), strings.Index(rule, "]"); open >= 0 && open < strings.Index(rule, ":") && end > open {
		at = end
	}
	colon := strings.Index(rule[at:], ":")
	if colon < 0 {
		return rule
	}
	at += colon + 1
	i := strings.Index(rule[at:], p.Value)
	if i < 0 {
		return rule
	}
	return rule[:at+i] + name + rule[at+i+len(p.Value):]
}

// cutExtension cuts an extension: rule, without its comment, in its parts.
func cutExtension(s string) (opts, name, rest string, err error) {
	s = strings.TrimSpace(strings.TrimSpace(s)[len("extension"):])
	if strings.HasPrefix(s, "[") {
		var ok bool
		if opts, s, ok = strings.Cut(s[1:], "]"); !ok || !strings.HasPrefix(strings.TrimSpace(s), ":") {
			return "", "", "", errors.New("write the option as in extension[onfail=block]:NAME")
		}
		if strings.TrimSpace(opts) == "" {
			return "", "", "", errors.New("write the option as in extension[onfail=block]:NAME")
		}
		s = strings.TrimSpace(s)
	}
	name, rest, _ = strings.Cut(s[1:], ";")
	return opts, strings.TrimSpace(name), strings.TrimSpace(rest), nil
}

// normalizeExtension writes a rule in one way; one that is wrong stays as it
// is, and parseExtension says why.
func normalizeExtension(s string) string {
	s = StripComment(s)
	neg := ""
	if strings.HasPrefix(s, "!") {
		neg, s = "!", strings.TrimSpace(s[1:])
	}
	p, err := parseExtension(s)
	if err != nil {
		return neg + s
	}
	out := "extension:"
	if p.OnFailBlock {
		out = "extension[onfail=block]:"
	}
	out += p.Value
	if p.Is != "" {
		out += ";is:" + p.Is
	}
	return neg + out
}

func parseExtension(s string) (Pattern, error) {
	p := Pattern{Raw: s, Kind: Script}
	opts, name, rest, err := cutExtension(s)
	if err != nil {
		return p, err
	}
	seen := false
	for _, o := range strings.FieldsFunc(opts, func(c rune) bool { return c == ';' || c == ',' }) {
		k, v, _ := strings.Cut(o, "=")
		v = strings.ToLower(strings.TrimSpace(v))
		switch {
		case !strings.EqualFold(strings.TrimSpace(k), "onfail"):
			return p, fmt.Errorf("extension: takes the option onfail=block only, not %q", strings.TrimSpace(o))
		case v != "block":
			return p, fmt.Errorf("onfail must be block, not %q", v)
		case seen:
			return p, errors.New("onfail= stands there twice")
		}
		seen, p.OnFailBlock = true, true
	}
	if name == "" {
		return p, errors.New("name the extension, as in " + extensionExample)
	}
	if err := CheckExtensionName(name); err != nil {
		return p, err
	}
	p.Value = name
	if rest == "" {
		return p, nil
	}
	loc := isRe.FindStringIndex(rest)
	if loc == nil {
		return p, fmt.Errorf("after the name only ;is: can stand, as in %s, not %q", extensionExample, rest)
	}
	word := strings.TrimSpace(rest[loc[1]:])
	switch strings.ToLower(word) {
	case "":
		return p, errors.New("write the word after is:, as in " + extensionExample)
	case "yes", "no", "true", "false", "block":
		return p, fmt.Errorf("is: is for a word of the extension's own, not %q: write extension:%s for its yes, and its answer \"block\" always blocks", word, name)
	}
	if CheckExtensionName(word) != nil {
		return p, errors.New("the word after is: has only letters, digits, dots, - and _")
	}
	p.Is = word
	return p, nil
}
