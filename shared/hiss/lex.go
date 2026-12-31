package hiss

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
)

type kind int

const (
	tEOF     kind = iota
	tNewline      // the end of a line that ends a rule
	tWord         // a site, an address, a number, a name
	tString       // "..." with \ and $name, or '...' as it stands
	tRegex        // /.../ or /.../i
	tPunct        // -> ( ) { } , | ! = and the comparisons
)

type token struct {
	kind  kind
	text  string // of a string: what it says; of a regex: between the slashes
	pos   int
	end   int
	glued bool // nothing stands between it and the token before
	fold  bool // /.../i
	fills bool // a text with $name in it; a $ that is only that is $$ then
}

// Error is what is wrong, and where: bytes Pos to End of the text.
type Error struct {
	Pos, End int
	Text     string
}

func (e *Error) Error() string { return e.Text }

func errAt(t token, f string, a ...any) error {
	return &Error{t.pos, max(t.end, t.pos), fmt.Sprintf(f, a...)}
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' }

var puncts = []string{"->", "==", "!=", "<=", ">=", "<", ">", "(", ")", "{", "}", ",", "|", "!", "=", "[", "]"}

// lex cuts the text into tokens. Line ends inside ( ) and [ ], and those
// around something that cannot end or begin a rule, are left out.
func lex(s string) ([]token, error) {
	if !utf8.ValidString(s) {
		return nil, &Error{0, 0, "this is no text: it has bytes that are no characters"}
	}
	out := make([]token, 0, len(s)/8+8)
	depth := 0
	for i := 0; i < len(s); {
		c := s[i]
		glued := i > 0 && len(out) > 0 && out[len(out)-1].end == i
		switch {
		case isSpace(c):
			i++
			continue
		case c == '\n':
			if depth == 0 {
				out = append(out, token{kind: tNewline, pos: i, end: i + 1})
			}
			i++
			continue
		case c == '#' && (i == 0 || isSpace(s[i-1]) || s[i-1] == '\n' || !glued || out[len(out)-1].kind == tPunct):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case c == '"' || c == '\'':
			t, n, err := lexString(s, i)
			if err != nil {
				return nil, err
			}
			t.glued = glued
			out = append(out, t)
			i = n
			continue
		case c == '/' && !(glued && out[len(out)-1].text == ")"):
			t, n, err := lexRegex(s, i)
			if err != nil {
				return nil, err
			}
			out = append(out, t)
			i = n
			continue
		}
		if p := punctAt(s, i); p != "" {
			switch p {
			case "(", "[":
				depth++
			case ")", "]":
				depth = max(0, depth-1)
			}
			out = append(out, token{kind: tPunct, text: p, pos: i, end: i + len(p), glued: glued})
			i += len(p)
			continue
		}
		n := wordEnd(s, i)
		out = append(out, token{kind: tWord, text: s[i:n], pos: i, end: n, glued: glued})
		i = n
	}
	out = append(out, token{kind: tNewline, pos: len(s), end: len(s)}, token{kind: tEOF, pos: len(s), end: len(s)})
	return joinLines(out), nil
}

// punctAt is the sign at i. "=" in front of a name is part of the name
// (=example.com), and ${ } in a word too.
func punctAt(s string, i int) string {
	for _, p := range puncts {
		if !strings.HasPrefix(s[i:], p) {
			continue
		}
		if p == "=" && i+1 < len(s) && !isSpace(s[i+1]) && s[i+1] != '\n' && (i == 0 || isSpace(s[i-1]) || strings.IndexByte("\n(|!", s[i-1]) >= 0) {
			return ""
		}
		return p
	}
	return ""
}

func wordEnd(s string, i int) int {
	start := i
	for i++; i < len(s); i++ {
		switch c := s[i]; {
		case isSpace(c) || strings.IndexByte("\n(),|\"'<>![]", c) >= 0:
			return i
		case c == '=' && i > start:
			return i
		case c == '-' && i+1 < len(s) && s[i+1] == '>':
			return i
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			for i < len(s) && s[i] != '}' && s[i] != '\n' {
				i++
			}
			if i == len(s) {
				return i
			}
		case c == '{' || c == '}':
			if s[start] == '$' && i == start+1 { // ${name}...
				for i < len(s) && s[i] != '}' && s[i] != '\n' {
					i++
				}
				if i == len(s) {
					return i
				}
				continue
			}
			return i
		}
	}
	return i
}

func lexString(s string, i int) (token, int, error) {
	q, from := s[i], i
	if q == '\'' { // as it stands: no \, no $name
		n := strings.IndexAny(s[i+1:], "'\n")
		if n < 0 {
			n = len(s) - i - 1
		}
		if i+1+n == len(s) || s[i+1+n] == '\n' {
			return token{}, 0, &Error{from, i + 1 + n, `the last quotation mark is missing; a text with ' in it goes in "..."`}
		}
		i += 1 + n
		return token{kind: tString, text: s[from+1 : i], pos: from, end: i + 1}, i + 1, nil
	}
	var b strings.Builder
	fills := false
	dollars := 0
	for i++; i < len(s) && s[i] != '\n'; i++ {
		switch s[i] {
		case q:
			t := token{kind: tString, text: b.String(), pos: from, end: i + 1, fills: fills}
			if !fills && dollars > 0 {
				t.text = strings.ReplaceAll(t.text, "$$", "$")
			}
			return t, i + 1, nil
		case '$':
			switch m := insideRe.FindStringIndex(s[i:]); {
			case m != nil && m[0] == 0 && !strings.HasPrefix(s[i:], "$$"):
				fills = true
				b.WriteByte('$')
			case i+1 < len(s) && (s[i+1] == '{' || s[i+1] >= 'A' && s[i+1] <= 'Z' || s[i+1] >= 'a' && s[i+1] <= 'z'):
				return token{}, 0, &Error{i, i + 2, `$ puts in what a name stands for, as in "Hello $name": write \$ for the sign, or the text in '...'`}
			default:
				dollars++
				b.WriteString("$$")
			}
		case '\\':
			i++
			if i == len(s) {
				break
			}
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '$':
				dollars++
				b.WriteString("$$")
			case '\\', '"', '\'':
				b.WriteByte(s[i])
			default:
				return token{}, 0, &Error{i - 1, i + 1, fmt.Sprintf(`\%c means nothing in a text: write \\ for a backslash, or the text in '...'`, s[i])}
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return token{}, 0, &Error{from, i, "the last quotation mark is missing"}
}

func lexRegex(s string, i int) (token, int, error) {
	from, class := i, false
	for i++; i < len(s) && s[i] != '\n'; i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			t := token{kind: tRegex, text: s[from+1 : i], pos: from, end: i + 1}
			if i+1 < len(s) && s[i+1] == 'i' {
				t.fold = true
				t.end++
			}
			if t.end < len(s) && !isSpace(s[t.end]) && strings.IndexByte("\n(),|", s[t.end]) < 0 {
				return token{}, 0, &Error{from, t.end, `a path needs its site in front, as in example.com/news or **/news; for a / in a regular expression write \/`}
			}
			return t, t.end, nil
		}
	}
	return token{}, 0, &Error{from, i, "a path needs its site in front, as in example.com/news or **/news; a regular expression ends with /"}
}

// joinLines leaves out the line ends that do not end a rule: after -> , and an
// operator, and before a line that begins with one.
func joinLines(in []token) []token {
	goesOn := func(t token) bool {
		return t.kind == tPunct && (t.text == "->" || t.text == ",") || t.kind == tWord && (t.text == "and" || t.text == "or")
	}
	out := in[:0] // never ahead of what is read
	for i, t := range in {
		if t.kind == tNewline {
			if len(out) == 0 || out[len(out)-1].kind == tNewline || goesOn(out[len(out)-1]) || out[len(out)-1].kind == tWord && out[len(out)-1].text == "not" {
				continue
			}
			j := i
			for j < len(in) && in[j].kind == tNewline {
				j++
			}
			if j < len(in) && goesOn(in[j]) && in[j].text != "," {
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

func isAddress(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
