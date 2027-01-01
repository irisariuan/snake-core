package paint

import "strings"

// regexMost is the longest regular expression that is looked for: each / that
// begins none would else be followed to the end of a long line.
const regexMost = 1000

var words = set(`async await break case catch class const continue debugger default delete do else
	export extends false finally for from function get if import in instanceof let new null of return set static
	super switch this throw true try typeof undefined var void while with yield`)

// operand: after these words a / begins a regular expression. After the others
// (this, null, true, get) it divides.
var operand = set(`await case delete do else extends in instanceof new of return throw typeof void yield`)

// heads have a ( ) in front of a statement, which may begin with one too.
var heads = set(`if while for with`)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(s) {
		m[w] = true
	}
	return m
}

// script colours JavaScript.
func (p painter) script(s string) {
	from := 0
	if strings.HasPrefix(s, "#!") {
		from = lineEnd(s, 0)
		p.add(Comment, s[:from])
	}
	// open is what closes the brackets around the place: ) or h for the one of
	// a head, ], }, and $ for the } of a ${ in a template.
	var open []byte
	last := ""      // the last piece that is no space or comment
	head := false   // last is the ) of a head
	value := false  // last ends a value, so that a / divides
	member := false // last is a . in front of a name
	for i := from; i < len(s); {
		c, end, kind := s[i], i+1, ""
		switch {
		case space(c), separator(s, i):
			if end = skipSpace(s, i); end == i {
				end += len("\u2028")
			}
			p.add("", s[i:end])
			i = end
			continue
		case strings.HasPrefix(s[i:], "//"):
			end = lineEnd(s, i)
			p.add(Comment, s[i:end])
			i = end
			continue
		case strings.HasPrefix(s[i:], "/*"):
			end = until(s, i+2, "*/")
			p.add(Comment, s[i:end])
			i = end
			continue
		case c == '"' || c == '\'':
			end, kind, value = Quoted(s, i, false), String, true
		case c == '`', c == '}' && len(open) > 0 && open[len(open)-1] == '$':
			if c == '}' {
				open = open[:len(open)-1]
				p.add("", "}")
				i++
			}
			var more bool
			end, more = template(s, i, c == '`')
			p.add(String, s[i:end])
			if value = !more; more {
				open = append(open, '$')
				p.add("", "${")
				end += 2
			}
			last, head, member = "`", false, false
			i = end
			continue
		case c == '/' && (!value || head):
			if n := regex(s, i); n > 0 {
				end, kind, value = n, String, true
			} else {
				value = false
			}
		case digit(c), c == '.' && end < len(s) && digit(s[end]):
			for end < len(s) && (goesOn(s, end) || s[end] == '.' ||
				(s[end] == '-' || s[end] == '+') && s[end-1]|0x20 == 'e' && !strings.HasPrefix(s[i:], "0x")) {
				end++
			}
			kind, value = Number, true
		case letter(c), c == '#', c == '@', c == '\\':
			for end < len(s) && goesOn(s, end) {
				end++
			}
			w := s[i:end]
			n := skipSpace(s, end)
			called := n < len(s) && s[n] == '('
			switch {
			case words[w] && !member && !(called && (w == "get" || w == "set" || w == "of" || w == "from")):
				kind, value = Word, !operand[w]
			case called:
				kind, value = Call, true
			default:
				value = true
			}
		default:
			switch c {
			case '(':
				b := byte(')')
				if heads[last] {
					b = 'h'
				}
				open, value = append(open, b), false
			case '[', '{':
				open, value = append(open, c+2), false // ] and } in ASCII
			case ')', ']', '}':
				was := byte(0)
				if n := len(open) - 1; n >= 0 && (open[n] == c || c == ')' && open[n] == 'h') {
					was, open = open[n], open[:n]
				}
				p.add("", s[i:end])
				last, head, value, member = s[i:end], c == ')' && was == 'h', c != '}', false
				i = end
				continue
			case '+', '-':
				// a++ / b
				value = value && i+1 < len(s) && s[i+1] == c || i > 0 && s[i-1] == c && value
			default:
				value = false
			}
		}
		p.add(kind, s[i:end])
		member = s[i:end] == "." && last != "." // not ...
		last, head = s[i:end], false
		i = end
	}
}

// separator: U+2028 or U+2029 is at i. They end a line.
func separator(s string, i int) bool {
	return strings.HasPrefix(s[i:], "\u2028") || strings.HasPrefix(s[i:], "\u2029")
}

// goesOn: the name or number in front of i goes on there.
func goesOn(s string, i int) bool { return (letter(s[i]) || digit(s[i])) && !separator(s, i) }

// lineEnd is where the line of i ends for JavaScript. What follows is code
// again, also where an editor shows no new line.
func lineEnd(s string, i int) int {
	if n := strings.IndexAny(s[i:], "\n\r\u2028\u2029"); n >= 0 {
		return i + n
	}
	return len(s)
}

// template returns the end of the text of a template, behind its ` or, if more,
// in front of ${.
func template(s string, i int, begins bool) (end int, more bool) {
	if begins {
		i++
	}
	for ; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			return i + 1, false
		case strings.HasPrefix(s[i:], "${"):
			return i, true
		}
	}
	return len(s), false
}

// regex returns the end of the regular expression at i, with its flags; 0: it
// is none.
func regex(s string, i int) int {
	in := false // [ ]
	s = s[:min(len(s), i+regexMost)]
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\n', '\r':
			return 0
		case 0xE2:
			if separator(s, i) {
				return 0
			}
		case '\\':
			if i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '\r' {
				i++
			}
		case '[':
			in = true
		case ']':
			in = false
		case '/':
			if in {
				continue
			}
			for i++; i < len(s) && letter(s[i]) && s[i] < 0x80; i++ {
			}
			return i
		}
	}
	return 0
}
