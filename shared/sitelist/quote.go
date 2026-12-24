package sitelist

import (
	"errors"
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
// regular expression the backslashes are the expression's own, \" and \:
// included. Whatever could be read in two ways is refused.

var (
	errNeedQuotes = errors.New(`put a value with a space, a colon or a quotation mark in "", as in replace:example.com;text:old;to:"new text"`)
	errQuoteEnd   = errors.New(`the quotation mark at the end of the value is missing: write \" for one that belongs to the value`)
	errQuoteRest  = errors.New(`the value ends at its second quotation mark: write \" for one that belongs to the value`)
	errCurly      = errors.New(`write straight quotation marks, "like these"`)
	errEscape     = errors.New(`write \\ for a backslash: only \n, \r and \t mean something else`)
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
	return unquote(raw, pattern, "")
}

// unquote is Unquote where also the letters in more can stand behind a
// backslash: s, a space.
func unquote(raw string, pattern bool, more string) (string, error) {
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
		raw = raw[1:n]
	default:
		escaped := false
		for _, c := range raw {
			if !escaped && (c == ':' || c == ';' || c == '"' || unicode.IsSpace(c)) {
				return "", errNeedQuotes
			}
			escaped = !escaped && c == '\\'
		}
	}
	if pattern || !strings.Contains(raw, `\`) {
		return raw, nil
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i++; i == len(raw) {
			return "", errEscape
		}
		switch c = raw[i]; {
		case c == 'n':
			c = '\n'
		case c == 'r':
			c = '\r'
		case c == 't':
			c = '\t'
		case strings.IndexByte(more, c) >= 0:
			c = ' '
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
	if v != "" && !quoteMark(v[0]) && !curly(v) && !strings.ContainsAny(v, `:;"\[]`) && strings.IndexFunc(v, unicode.IsSpace) < 0 {
		return v
	}
	return `"` + escape.Replace(v) + `"`
}

// quotePattern is Quote for a regular expression.
func quotePattern(v string) string {
	if got, err := Unquote(v, true); err == nil && got == v {
		return v
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] == '\\' && i+1 < len(v):
			b.WriteByte(v[i])
			i++
		case v[i] == '"':
			b.WriteByte('\\')
		}
		b.WriteByte(v[i])
	}
	b.WriteByte('"')
	return b.String()
}

// Upgrade writes a saved line the way it is written now. Before values had
// quotation marks, a text went on to the end of the line, and only ;to: of a
// replace: line ended it. A line that can be read as it is, or that was wrong
// then too, stays the same. It is for lines that were saved, never for those
// that someone writes now: they are refused, not guessed.
func Upgrade(line string) string {
	if _, err := Read(line); err == nil {
		return line
	}
	p, ok, err := Cut(line)
	if !ok || err != nil || p.Verb == "" || p.Verb == fake || edits(p.Verb) || p.By == fieldKey { // these always had them
		return line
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
		v := o.Value.in(line)
		regex = regex || o.Name == "regex" && strings.EqualFold(v, "true")
		if _, err := Unquote(v, false); err != nil {
			put(o.Value, Quote(v))
		}
	}
	if p.HasText {
		all := trim(line, 0, len(line))
		text, with := trim(line, p.Key.To, all.To), Span{}
		if p.Verb == replace {
			if loc := toRe.FindStringIndex(line[p.Key.To:all.To]); loc != nil {
				with = trim(line, p.Key.To+loc[1], all.To)
				text = trim(line, p.Key.To, p.Key.To+loc[0])
			}
		}
		if text.From == text.To {
			return line
		}
		if regex {
			put(text, quotePattern(text.in(line)))
		} else {
			put(text, Quote(text.in(line)))
		}
		if with.To > 0 {
			v := with.in(line)
			if v == "" {
				return line
			}
			if regex {
				v = oldEscapes.Replace(v)
			}
			put(with, Quote(v))
		}
	}
	b.WriteString(line[at:])
	if _, err := Read(b.String()); err != nil {
		return line
	}
	return b.String()
}

// oldEscapes are those a replacement had with regex=true.
var oldEscapes = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\s`, " ")
