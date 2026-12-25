package sitelist

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Values: what stands behind ;text: and ;to:, and the values of options.
//
//	replace:example.com;text:old;to:"new text"
//	drop:example.com;text:"token: abc"   # why
//	drop[app="/Applications/My App.app"]:example.com;text:secret
//
// A value with a space, a colon, a semicolon or a quotation mark in it stands
// between "" or ''. Inside and outside of them a backslash takes away the
// meaning of the character behind it, and \n, \r and \t are a new line, a
// return and a tab. Any other letter or digit behind a backslash is refused. In a
// regular expression the backslashes are the expression's own; only \" in "" is
// a quotation mark. Whatever could be read in two ways is refused.

var (
	errNeedQuotes = errors.New(`put a value with a space, a colon or a quotation mark in "", as in replace:example.com;text:old;to:"new text"`)
	errQuoteEnd   = errors.New(`the quotation mark at the end of the value is missing: write \" for one that belongs to the value`)
	errQuoteRest  = errors.New(`the value ends at its second quotation mark: write \" for one that belongs to the value`)
	errCurly      = errors.New(`write straight quotation marks, "like these"`)
	errEscape     = errors.New(`write \\ for a backslash: only \n, \r and \t mean something else`)
	errLast       = errors.New(`nothing is behind the last backslash: write \\ for a backslash, and put a value that ends with a space in ""`)
	errHash       = errors.New(`put the value in "": a # behind a space begins a comment`)
	errRest       = errors.New(`nothing goes behind the value: options go in brackets behind the command, and a value with ; in it goes in ""`)
)

func quoteMark(c byte) bool { return c == '"' || c == '\'' }

func curly(v string) bool {
	return strings.HasPrefix(v, "“") || strings.HasPrefix(v, "”") || strings.HasPrefix(v, "„") || strings.HasPrefix(v, "‘") || strings.HasPrefix(v, "’")
}

// closing is where the quoted text ends that s begins with (-1: nowhere).
func closing(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case s[0]:
			return i
		}
	}
	return -1
}

// skipQuoted is where a value that begins at from goes on behind its
// quotation marks: from itself when it has none, to when they are not closed.
func skipQuoted(line string, from, to int) int {
	i := trim(line, from, to).From
	if i == to || !quoteMark(line[i]) {
		return from
	}
	if n := closing(line[i:to]); n >= 0 {
		return i + n + 1
	}
	return to
}

// closed: the option has a value whose quotation marks are closed, or none.
func closed(option string) bool {
	v := option[strings.IndexByte(option, '=')+1:]
	i := trim(v, 0, len(v)).From
	return i == len(v) || !quoteMark(v[i]) || closing(v[i:]) >= 0
}

// valueEnd is where the value ends that begins at from: at a semicolon, a
// comment or to.
func valueEnd(line string, from, to int) int {
	for i := skipQuoted(line, from, to); i < to; i++ {
		switch {
		case line[i] == '\\':
			i++
		case line[i] == ';' || line[i] == ' ' && i+1 < to && line[i+1] == '#':
			return i
		}
	}
	return to
}

// Unquote is the value that is written as raw in a line. With pattern it is a
// regular expression, which keeps its backslashes.
func Unquote(raw string, pattern bool) (string, error) {
	return unquote(raw, pattern, false)
}

// unquote is Unquote. With expand it is what a regular expression puts in:
// \s is a space there, and \$ a $ that means no group.
func unquote(raw string, pattern, expand bool) (string, error) {
	mark := byte(0)
	switch {
	case raw == "":
		return "", nil
	case curly(raw):
		return "", errCurly
	case quoteMark(raw[0]):
		n := closing(raw)
		if n < 0 {
			return "", errQuoteEnd
		}
		if n != len(raw)-1 {
			return "", errQuoteRest
		}
		mark, raw = raw[0], raw[1:n]
	default:
		escaped := false
		for _, c := range raw {
			if !escaped && (c == ':' || c == ';' || c == '"' || unicode.IsSpace(c)) {
				return "", errNeedQuotes
			}
			escaped = !escaped && c == '\\'
		}
	}
	if n := len(raw) - len(strings.TrimRight(raw, `\`)); n%2 == 1 {
		return "", errLast
	}
	if !strings.Contains(raw, `\`) {
		return raw, nil
	}
	var b strings.Builder
	if pattern { // only the mark's own backslash is not the expression's
		for i := 0; i < len(raw); i++ {
			if raw[i] == '\\' {
				if i++; raw[i] != mark {
					b.WriteByte('\\')
				}
			}
			b.WriteByte(raw[i])
		}
		return b.String(), nil
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++ // it is not the last one
		switch c = raw[i]; {
		case c == 'n':
			c = '\n'
		case c == 'r':
			c = '\r'
		case c == 't':
			c = '\t'
		case expand && c == 's':
			c = ' '
		case expand && c == '$':
			b.WriteByte('$') // $$ is one for Regexp.Expand
		case c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			return "", errEscape
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

// Quote writes a value for a line, between "" where it needs them. Unquote
// reads it.
func Quote(v string) string {
	if v != "" && v[0] != '#' && !quoteMark(v[0]) && !curly(v) && !strings.ContainsAny(v, `:;"\[]`) && strings.IndexFunc(v, unicode.IsSpace) < 0 {
		return v
	}
	return `"` + escape.Replace(v) + `"`
}

// quotePattern is Quote for a regular expression.
func quotePattern(v string) string {
	if got, err := Unquote(v, true); err == nil && got == v && v[0] != '#' {
		return v
	}
	marks := `"'`
	if strings.Contains(v, `"`) && !strings.Contains(v, "'") {
		marks = `'"`
	}
	for i := range marks {
		q := inMarks(v, marks[i])
		if got, err := Unquote(q, true); err == nil && got == v {
			return q
		}
	}
	// A backslash stands behind \Q, in front of a mark or at the end.
	return inMarks(withoutQ(v), marks[0])
}

func inMarks(v string, mark byte) string {
	b := []byte{mark}
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			b = append(b, v[i])
			i++
		} else if v[i] == mark {
			b = append(b, '\\')
		}
		b = append(b, v[i])
	}
	return string(append(b, mark))
}

// withoutQ writes the text between \Q and \E of a regular expression with a
// backslash before each character that needs one.
func withoutQ(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] != '\\' || i+1 == len(v):
			b.WriteByte(v[i])
		case v[i+1] == 'Q':
			text, _, found := strings.Cut(v[i+2:], `\E`)
			b.WriteString(regexp.QuoteMeta(text))
			if i += 1 + len(text); found {
				i += 2
			}
		default:
			b.WriteString(v[i : i+2])
			i++
		}
	}
	return b.String()
}

// Upgrade writes a line from before values had quotation marks the way it is
// written now, with the meaning it had: a text went on to the end of the line,
// only ;to: of a replace: line ended it, and quotation marks and backslashes
// were part of it. A line that was wrong then stays the same.
//
// The line does not show which form it has: only the caller knows that it is
// an old one, and a line that has the new form would be changed.
func Upgrade(line string) string {
	p, ok, err := cutAs(line, true)
	if !ok || err != nil || p.Verb == "" || p.Verb == fake || edits(p.Verb) || p.By == fieldKey { // these always had them
		return line
	}
	if slices.ContainsFunc(p.Params, func(o Param) bool { return repeats[o.Name] && o.Name != "header" }) {
		return line // so had these options
	}
	var b strings.Builder
	at := 0
	put := func(s Span, v string) {
		b.WriteString(line[at:s.From])
		b.WriteString(v)
		at = s.To
	}
	regex := false
	for _, o := range p.Params {
		if v := o.Value.in(line); v != "" {
			regex = regex || o.Name == "regex" && strings.EqualFold(v, "true")
			put(o.Value, Quote(v))
		}
	}
	if v := p.Text.in(line); v != "" && regex {
		put(p.Text, quotePattern(v))
	} else if v != "" {
		put(p.Text, Quote(v))
	}
	if v := p.With.in(line); v != "" {
		if regex {
			v = oldEscapes.Replace(v)
		}
		put(p.With, Quote(v))
	}
	b.WriteString(line[at:])
	if _, err := Read(b.String()); err != nil {
		return line
	}
	return b.String()
}

// oldEscapes are those a replacement had with regex=true.
var oldEscapes = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\s`, " ")
