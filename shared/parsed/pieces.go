package parsed

import (
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/irisariuan/snake-core/shared/paint"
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

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func digit(c byte) bool { return c >= '0' && c <= '9' }

func skipSpace(s string, i int) int {
	for i < len(s) && space(s[i]) {
		i++
	}
	return i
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
			end := paint.Quoted(s, i, true)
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

// painted colours s as it is. The letters of strings in JSON show as such.
func (p *pieces) painted(format, s string) {
	paint.Each(format, s, func(kind, s string) {
		if (format == paint.JSON || format == paint.Events) && (kind == "key" || kind == "string") {
			s = letters(s)
		}
		p.add(kind, s)
	})
}
