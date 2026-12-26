package parsed

import (
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	// runsMax is how many pieces are coloured; the rest is one more. Apps
	// draw every piece by itself.
	runsMax = 4000
	// linesMax is how long laid out JSON gets before the rest goes on
	// without new lines (deep nesting is mostly spaces).
	linesMax = 192 << 10
	deepest  = 24
)

func written(r rune) string { return `\u{` + strconv.FormatInt(int64(r), 16) + "}" }

// pieces collects runs, neighbours of one kind as one.
type pieces struct {
	runs []Run
	kind string
	now  strings.Builder
	size int
	// ended: full said that there is more.
	ended bool
}

func (p *pieces) add(kind, s string) {
	if s == "" {
		return
	}
	if len(p.runs) >= runsMax {
		kind = ""
	}
	if kind != p.kind && p.now.Len() > 0 && (kind != "" || strings.TrimSpace(s) != "") {
		p.flush()
	}
	if p.now.Len() == 0 {
		p.kind = kind
	}
	p.now.WriteString(s)
	p.size += len(s)
}

func (p *pieces) flush() {
	p.runs = append(p.runs, Run{p.kind, p.now.String()})
	p.now.Reset()
}

func (p *pieces) done() []Run {
	if p.now.Len() > 0 {
		p.flush()
	}
	return p.runs
}

func space(c byte) bool  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }
func letter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' || c == '_' || c == '$' || c >= 0x80 }

func skipSpace(s string, i int) int {
	for i < len(s) && space(s[i]) {
		i++
	}
	return i
}

// quoted returns the end of the string that begins at i. One that is not
// closed ends with the text, or with its line if it has to.
func quoted(s string, i int, lines bool) int {
	q := s[i]
	for i++; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == q:
			return i + 1
		case s[i] == '\n' && !lines:
			return i
		}
	}
	return len(s)
}

// json lays out JSON and colours it. It takes any text: what was cut, or is
// not quite JSON, shows as far as it goes.
func (p *pieces) json(s string) {
	depth := 0
	line := func() {
		if p.size < linesMax {
			p.add("", "\n"+strings.Repeat("  ", min(depth, deepest)))
		}
	}
	after := false // a value: another one at the top begins a line
	for i := skipSpace(s, 0); i < len(s); i = skipSpace(s, i) {
		c := s[i]
		if depth == 0 && after && !strings.ContainsRune(",:]}", rune(c)) {
			line()
		}
		after = true
		switch c {
		case '{', '[':
			end := skipSpace(s, i+1)
			if end < len(s) && s[end] == c+2 { // } and ] in ASCII
				p.add("", s[i:i+1]+s[end:end+1])
				i = end + 1
				continue
			}
			p.add("", s[i:i+1])
			depth++
			line()
			after = false
			i++
		case '}', ']':
			depth = max(depth-1, 0)
			line()
			p.add("", s[i:i+1])
			i++
		case ',':
			p.add("", ",")
			line()
			after = false
			i++
		case ':':
			p.add("", ": ")
			after = false
			i++
		case '"':
			end := quoted(s, i, true)
			kind := "string"
			if n := skipSpace(s, end); n < len(s) && s[n] == ':' {
				kind = "key"
			}
			p.add(kind, letters(s[i:end]))
			i = end
		default:
			end := i + 1
			for end < len(s) && !space(s[end]) && !strings.ContainsRune(`,:{}[]"`, rune(s[end])) {
				end++
			}
			kind := "word"
			if digit(c) || c == '-' {
				kind = "number"
			}
			p.add(kind, s[i:end])
			i = end
		}
	}
}

// letters shows the letters that a JSON string has as \u4f60. ASCII stays as
// it is written: it may be a quote.
func letters(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	unit := func(i int) rune {
		if i+6 > len(s) || s[i] != '\\' || s[i+1] != 'u' {
			return -1
		}
		n, err := strconv.ParseUint(s[i+2:i+6], 16, 16)
		if err != nil {
			return -1
		}
		return rune(n)
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		r, n := unit(i), 6
		if utf16.IsSurrogate(r) {
			r, n = utf16.DecodeRune(r, unit(i+6)), 12
			if r == '\uFFFD' {
				r = -1
			}
		}
		if r < 0xA0 {
			b.WriteString(s[i : i+2]) // also \\, so that what follows is not an escape
			i += 2
			continue
		}
		b.WriteRune(r)
		i += n
	}
	return clean(b.String())
}

// markup colours HTML and XML.
func (p *pieces) markup(s string, html bool) {
	for i := 0; i < len(s); {
		if s[i] != '<' || i+1 == len(s) || !letter(s[i+1]) && !strings.ContainsRune("/!?", rune(s[i+1])) {
			end := len(s)
			if n := strings.IndexByte(s[i+1:], '<'); n >= 0 {
				end = i + 1 + n
			}
			p.add("", s[i:end])
			i = end
			continue
		}
		if strings.HasPrefix(s[i:], "<!--") {
			end := until(s, i+4, "-->")
			p.add("comment", s[i:end])
			i = end
			continue
		}
		if strings.HasPrefix(s[i:], "<![CDATA[") {
			end := until(s, i, "]]>")
			p.add("string", s[i:end])
			i = end
			continue
		}
		end := i + 2
		for end < len(s) && !space(s[end]) && s[end] != '>' && s[end] != '/' {
			end++
		}
		name := strings.ToLower(s[i+1 : end])
		p.add("tag", s[i:end])
		i = p.attributes(s, end)
		if html && (name == "script" || name == "style") {
			end := len(s)
			if n := closing(s[i:], name); n >= 0 {
				end = i + n
			}
			p.code(s[i:end], name == "script")
			i = end
		}
	}
}

// closing finds </name, in any case.
func closing(s, name string) int {
	for i := 0; ; i += 2 {
		n := strings.Index(s[i:], "</")
		if n < 0 {
			return -1
		}
		i += n
		if end := i + 2 + len(name); end <= len(s) && strings.EqualFold(s[i+2:end], name) {
			return i
		}
	}
}

func until(s string, i int, mark string) int {
	if n := strings.Index(s[min(i, len(s)):], mark); n >= 0 {
		return min(i, len(s)) + n + len(mark)
	}
	return len(s)
}

// attributes colours the rest of a tag and returns its end.
func (p *pieces) attributes(s string, i int) int {
	value := false
	for i < len(s) {
		c := s[i]
		end := i + 1
		switch {
		case c == '>':
			p.add("tag", ">")
			return end
		case space(c):
			end = skipSpace(s, i)
			p.add("", s[i:end])
		case c == '=':
			p.add("", "=")
			value = true
			i = end
			continue
		case c == '"' || c == '\'':
			if n := strings.IndexByte(s[end:], c); n >= 0 {
				end += n + 1
			} else {
				end = len(s)
			}
			p.add("string", s[i:end])
			value = false
		case c == '/' && !value || c == '?':
			p.add("tag", s[i:end])
		default:
			for end < len(s) && !space(s[end]) && s[end] != '>' && (value || s[end] != '=') {
				end++
			}
			kind := "key"
			if value {
				kind = "string"
			}
			p.add(kind, s[i:end])
			value = false
		}
		i = end
	}
	return i
}

var scriptWords = func() map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(`async await break case catch class const continue debugger default delete do else
		export extends false finally for from function get if import in instanceof let new null of return set static
		super switch this throw true try typeof undefined var void while with yield`) {
		m[w] = true
	}
	return m
}()

// events colours server-sent events: the names of their fields, and JSON in
// them, which stays on its line.
func (p *pieces) events(s string) {
	for line := range strings.Lines(s) {
		i := strings.IndexByte(line, ':')
		switch {
		case i == 0:
			p.add("comment", line)
			continue
		case i < 0:
			p.add("", line)
			continue
		}
		p.add("key", line[:i])
		p.add("", ":")
		if v := line[i+1:]; strings.HasPrefix(strings.TrimSpace(v), "{") || strings.HasPrefix(strings.TrimSpace(v), "[") {
			p.jsonLine(v)
		} else {
			p.add("", v)
		}
	}
}

// jsonLine colours JSON as it is laid out.
func (p *pieces) jsonLine(s string) {
	for i := 0; i < len(s); {
		c, end, kind := s[i], i+1, ""
		switch {
		case c == '"':
			end, kind = quoted(s, i, false), "string"
			if n := skipSpace(s, end); n < len(s) && s[n] == ':' {
				kind = "key"
			}
			p.add(kind, letters(s[i:end]))
			i = end
			continue
		case digit(c), c == '-', letter(c):
			for end < len(s) && (digit(s[end]) || letter(s[end]) || strings.IndexByte("+-.", s[end]) >= 0) {
				end++
			}
			if kind = "word"; digit(c) || c == '-' {
				kind = "number"
			}
		}
		p.add(kind, s[i:end])
		i = end
	}
}

// code colours JavaScript (script) or CSS: comments, strings, numbers and
// words, which is what can be told without reading the language.
func (p *pieces) code(s string, script bool) {
	for i := 0; i < len(s); {
		c := s[i]
		end := i + 1
		kind := ""
		switch {
		case strings.HasPrefix(s[i:], "/*"):
			end, kind = until(s, i+2, "*/"), "comment"
		case script && strings.HasPrefix(s[i:], "//"):
			kind = "comment"
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				end = i + n
			} else {
				end = len(s)
			}
		case c == '"' || c == '\'' || c == '`' && script:
			end, kind = quoted(s, i, c == '`'), "string"
		case digit(c), !script && c == '#':
			for end < len(s) && (digit(s[end]) || letter(s[end]) || s[end] == '.' || s[end] == '%') {
				end++
			}
			if kind = "number"; c == '#' && !hexColor(s[i+1:end]) {
				kind = "tag" // #name
			}
		case letter(c), !script && (c == '@' || c == '-' && end < len(s) && (s[end] == '-' || letter(s[end]))):
			for end < len(s) && (letter(s[end]) || digit(s[end]) || !script && s[end] == '-') {
				end++
			}
			if script {
				if scriptWords[s[i:end]] {
					kind = "word"
				}
			} else if c == '@' {
				kind = "word"
			} else if n := skipSpace(s, end); n < len(s) && s[n] == ':' {
				kind = "key"
			}
		}
		p.add(kind, s[i:end])
		i = end
	}
}

func hexColor(s string) bool {
	switch len(s) {
	case 3, 4, 6, 8:
		_, err := strconv.ParseUint(s, 16, 32)
		return err == nil
	}
	return false
}
