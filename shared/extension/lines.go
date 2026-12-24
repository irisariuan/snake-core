package extension

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Shown is a line of a text as a person looks at it: what changed, and nothing
// that cannot be seen.
type Shown struct {
	// Kind is "+" for a line that is new, "-" for one that is gone, else "".
	Kind string `json:"kind,omitempty"`
	// Number is its number in the text as it is now. 0: it is gone, stands for
	// lines that are left out, or goes on with the line before it after a
	// character that ends a line for JavaScript, though not for an editor.
	Number int    `json:"number,omitempty"`
	Text   string `json:"text"`
	// Odd: a character in it cannot be seen, or turns others around. Text has
	// \u{…} in its place.
	Odd bool `json:"odd,omitempty"`
}

const (
	// linesMost is about the most lines and lineMost the longest one of a
	// message. Code is always shown whole.
	linesMost = 3000
	lineMost  = 2000
	// compareMost bounds the work of comparing two texts line by line.
	compareMost = 1 << 20
)

// CodeLines shows the code of an extension; before, if not nil, is the code it
// takes the place of.
func CodeLines(code string, before *string) []Shown {
	if before == nil {
		return shown(changes(nil, split(code, false), 0))
	}
	out := changes(split(*before, false), split(code, false), 0)
	if *before != code && !marked(out) { // only the ends of lines
		out = changes(split(*before, true), split(code, true), 0)
	}
	return shown(out)
}

// MessageLines shows what became of a message; after nil: nothing did.
func MessageLines(before Message, after *Message) []Shown {
	if after == nil {
		return shown(cut(changes(nil, split(messageText(before, false), false), linesMost)))
	}
	was, now := messageText(before, true), messageText(*after, true)
	out := changes(split(messageText(before, false), false), split(messageText(*after, false), false), linesMost)
	if was != now && !marked(out) { // only what is left out for the eye
		out = changes(split(was, true), split(now, true), linesMost)
	}
	return shown(cut(out))
}

// ConnectionLines shows what function connection is told.
func ConnectionLines(c Connection) []Shown {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil
	}
	return shown(cut(changes(nil, split(string(b), false), linesMost)))
}

func marked(lines []Shown) bool {
	return slices.ContainsFunc(lines, func(l Shown) bool { return l.Kind != "" })
}

// line is a line of a text. on: it goes on with the one before it for all but
// JavaScript.
type line struct {
	text string
	on   bool
}

// split makes lines of a text. One also ends where only JavaScript has it end:
// what follows is code, though it may look like the rest of a comment. exact
// keeps the carriage returns before the ends of lines.
func split(s string, exact bool) []line {
	if !exact {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	out := make([]line, 0, strings.Count(s, "\n")+1)
	for l := range strings.SplitSeq(s, "\n") {
		on := false
		for {
			i := strings.IndexAny(l, "\r\u2028\u2029")
			if i < 0 || exact && i == len(l)-1 {
				break
			}
			if l[i] == '\r' {
				i++
			} else {
				i += len("\u2028")
			}
			out = append(out, line{l[:i], on})
			l, on = l[i:], true
		}
		out = append(out, line{l, on})
	}
	return out
}

func messageText(m Message, exact bool) string {
	var b strings.Builder
	if m.Status != 0 {
		b.WriteString(strconv.Itoa(m.Status))
	} else {
		b.WriteString(m.Method + " " + m.URL)
	}
	names := make([]string, 0, len(m.Headers))
	for name := range m.Headers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, v := range m.Headers[name] {
			b.WriteString("\n" + name + ": " + v)
		}
	}
	if m.Body != nil && *m.Body != "" {
		b.WriteString("\n\n")
		// One long line would only say that something changed.
		if !exact && indent(&b, *m.Body) {
			return b.String()
		}
		b.WriteString(*m.Body)
	}
	return b.String()
}

// indent writes JSON with a line for each of its parts, unless that would be
// far longer than it is: deep in others, the blanks alone fill the memory.
func indent(b *strings.Builder, s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") || !json.Valid([]byte(s)) {
		return false
	}
	// parts calls f for each byte outside of strings, and str for each string.
	parts := func(f func(c byte), str func(string)) {
		for i := 0; i < len(s); i++ {
			if s[i] != '"' {
				if s[i] > ' ' {
					f(s[i])
				}
				continue
			}
			from := i
			for i++; s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
			str(s[from : i+1])
		}
	}
	size, depth := len(s), 0
	parts(func(c byte) {
		switch c {
		case '{', '[':
			depth++
			size += 1 + 2*depth
		case '}', ']':
			depth--
			size += 1 + 2*depth
		case ',':
			size += 1 + 2*depth
		case ':':
			size++
		}
	}, func(string) {})
	if size > 8*len(s)+1<<10 {
		return false
	}
	b.Grow(size)
	depth, opened := 0, false
	next := func() {
		b.WriteByte('\n')
		for range depth {
			b.WriteString("  ")
		}
	}
	first := func() {
		if opened {
			next()
			opened = false
		}
	}
	parts(func(c byte) {
		switch c {
		case '{', '[':
			first()
			b.WriteByte(c)
			depth++
			opened = true
		case '}', ']':
			depth--
			if !opened {
				next()
			}
			opened = false
			b.WriteByte(c)
		case ',':
			b.WriteByte(c)
			next()
		case ':':
			b.WriteString(": ")
		default:
			first()
			b.WriteByte(c)
		}
	}, func(str string) {
		first()
		b.WriteString(str)
	})
	return true
}

// changes compares two texts; without was nothing is new. All of now is in it,
// and what is gone. most, if not 0, is about how many lines it gives at most:
// what is left out is counted, and what changed comes first.
func changes(was, now []line, most int) []Shown {
	added := "+"
	if was == nil {
		added = ""
	}
	start := 0
	for start < len(was) && start < len(now) && was[start] == now[start] {
		start++
	}
	end := 0
	for end < len(was)-start && end < len(now)-start && was[len(was)-1-end] == now[len(now)-1-end] {
		end++
	}
	out := make([]Shown, 0, min(len(was)+len(now), 2*max(most, len(now))))
	n := 0
	add := func(kind string, l line) {
		s := Shown{Kind: kind, Text: l.text}
		if kind != "-" && !l.on {
			n++
			s.Number = n
		}
		out = append(out, s)
	}
	// part adds lines that are all of one kind, at most so many: the first
	// ones, and as many of the last if tail.
	part := func(kind string, lines []line, most int, tail bool) {
		skip := len(lines) - most
		if most == 0 || skip <= 0 {
			skip = 0
			most = len(lines)
		}
		head := most
		if skip > 0 && tail {
			head = most / 2
		}
		for i, l := range lines {
			if i < head || i >= head+skip {
				add(kind, l)
				continue
			}
			if i == head {
				out = append(out, Shown{Kind: kind, Text: fmt.Sprintf("… (+%d)", skip)})
			}
			if kind != "-" && !l.on {
				n++
			}
		}
	}
	if was == nil {
		part("", now, most, false)
		return out
	}
	part("", now[:start], most/3, true)
	a, b := was[start:len(was)-end], now[start:len(now)-end]
	if len(a) > 0 && len(b) > 0 && len(a) <= compareMost/len(b) && (most == 0 || len(a)+len(b) <= most) {
		// same[i][j]: how many lines a[i:] and b[j:] can have in common.
		w := len(b) + 1
		same := make([]int32, (len(a)+1)*w)
		for i := len(a) - 1; i >= 0; i-- {
			for j := len(b) - 1; j >= 0; j-- {
				if a[i] == b[j] {
					same[i*w+j] = same[(i+1)*w+j+1] + 1
				} else {
					same[i*w+j] = max(same[(i+1)*w+j], same[i*w+j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] == b[j]:
				add("", b[j])
				i, j = i+1, j+1
			case same[(i+1)*w+j] >= same[i*w+j+1]:
				add("-", a[i])
				i++
			default:
				add(added, b[j])
				j++
			}
		}
		a, b = a[i:], b[j:]
	}
	part("-", a, most/6, false)
	part(added, b, most/6, false)
	part("", now[len(now)-end:], most/3, false)
	return out
}

// cut shortens long lines of a message: those that took the place of others
// to where they differ.
func cut(lines []Shown) []Shown {
	for i := 0; i < len(lines); {
		gone := i
		for i < len(lines) && lines[i].Kind == "-" {
			i++
		}
		next := i
		for i < len(lines) && lines[i].Kind == "+" {
			i++
		}
		if i == gone {
			lines[i].Text = around(lines[i].Text, 0)
			i++
			continue
		}
		for j := gone; j < i; j++ {
			at := 0
			if other := j + next - gone; j < next && other < i {
				a, b := lines[j].Text, lines[other].Text
				for at < len(a) && at < len(b) && a[at] == b[at] {
					at++
				}
				lines[other].Text = around(b, at)
			} else if j >= next && j-next < next-gone {
				continue // with the line it took the place of
			}
			lines[j].Text = around(lines[j].Text, at)
		}
	}
	return lines
}

// around is what is near the place at of a long line.
func around(s string, at int) string {
	if len(s) <= lineMost {
		return s
	}
	from := max(0, min(at-lineMost/4, len(s)-lineMost))
	out := strings.ToValidUTF8(s[from:from+lineMost], "")
	if from > 0 {
		out = fmt.Sprintf("(%d+) … ", from) + out
	}
	if left := len(s) - from - lineMost; left > 0 {
		out += fmt.Sprintf(" … (+%d)", left)
	}
	return out
}

// shown makes what cannot be seen visible: a person decides by what they see.
func shown(lines []Shown) []Shown {
	for i := range lines {
		lines[i].Text, lines[i].Odd = visible(lines[i].Text)
	}
	return lines
}

// odd reports whether nothing, only a blank, or something unknown is seen of
// r, or whether it changes how others are seen.
func odd(r rune) bool {
	switch {
	case r == ' ' || r == '\t':
		return false
	case !unicode.IsGraphic(r) || unicode.Is(unicode.Zs, r) || r == 0x2800:
		return true
	}
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

func visible(s string) (string, bool) {
	if strings.IndexFunc(s, odd) < 0 {
		return s, false
	}
	var b strings.Builder
	for _, r := range s {
		if odd(r) {
			fmt.Fprintf(&b, "\\u{%X}", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String(), true
}
