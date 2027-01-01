package extension

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/shared/paint"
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
	// Parts are the colours of Text.
	Parts []paint.Part `json:"parts,omitempty"`

	runs []kinded // the line as it is, in pieces
}

type kinded struct{ kind, text string }

const (
	// linesMost is about the most lines and lineMost the longest one of a
	// message. Code is always shown whole.
	linesMost = 3000
	lineMost  = 2000
	// changesMost is the most changed lines for which what stayed between them
	// is looked for: the memory grows with its square (4 MB).
	changesMost = 1000
	// partsMost is about how many pieces of a text are coloured.
	partsMost = 20000
)

// CodeLines shows the code of an extension; before, if not nil, is the code it
// takes the place of.
func CodeLines(code string, before *string) []Shown {
	script := func(text string, add func(kind, s string)) { paint.Each(paint.JavaScript, text, add) }
	if before == nil {
		now := split(code, false)
		return shown(painted(compared(nil, now), nil, now, script, script))
	}
	// Only the ends of lines changed: else nothing would be seen of it.
	exact := *before != code && unixEnds(*before) == unixEnds(code)
	was, now := split(*before, exact), split(code, exact)
	return shown(painted(compared(was, now), was, now, script, script))
}

// MessageLines shows what became of a message; after nil: nothing did.
func MessageLines(before Message, after *Message) []Shown {
	if after == nil {
		now := split(messageText(before, niceBody(before.Body)), false)
		return shown(cut(some(painted(compared(nil, now), nil, now, nil, before.paint))))
	}
	was, now := niceBody(before.Body), niceBody(after.Body)
	exact := was == now && before.Body != nil && after.Body != nil && *before.Body != *after.Body
	if exact { // only what is left out for the eye
		was, now = *before.Body, *after.Body
	}
	old, lines := split(messageText(before, was), exact), split(messageText(*after, now), exact)
	return shown(cut(some(painted(compared(old, lines), old, lines, before.paint, after.paint))))
}

// ConnectionLines shows what function connection is told.
func ConnectionLines(c Connection) []Shown {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil
	}
	now := split(string(b), false)
	return shown(cut(some(painted(compared(nil, now), nil, now, nil, func(text string, add func(kind, s string)) { paint.Each(paint.JSON, text, add) }))))
}

// paint colours the text of messageText.
func (m Message) paint(text string, add func(kind, s string)) {
	top, body, _ := strings.Cut(text, "\n\n")
	first := true
	for l := range strings.Lines(top) {
		if name, _, ok := strings.Cut(l, ":"); ok && !first {
			add(paint.Key, name)
			l = l[len(name):]
		}
		add("", l)
		first = false
	}
	if len(top) == len(text) {
		return
	}
	add("", "\n\n")
	mt := ""
	for name, v := range m.Headers {
		if strings.EqualFold(name, "content-type") && len(v) > 0 {
			mt, _, _ = strings.Cut(v[0], ";")
		}
	}
	paint.Each(paint.Format(strings.ToLower(strings.TrimSpace(mt)), body), body, add)
}

// painted gives the lines of compared(was, now) their colours.
func painted(lines []Shown, was, now []line, old, new func(text string, add func(kind, s string))) []Shown {
	a, b := coloured(was, old), coloured(now, new)
	for i := range lines {
		from := &b
		if lines[i].Kind == "-" {
			from = &a
		} else if len(a) > 0 && lines[i].Kind == "" {
			a = a[1:]
		}
		if len(*from) > 0 {
			lines[i].runs, *from = (*from)[0], (*from)[1:]
		}
	}
	return lines
}

// coloured cuts the colours of a text at the ends of its lines.
func coloured(lines []line, colours func(text string, add func(kind, s string))) [][]kinded {
	if len(lines) == 0 {
		return nil
	}
	var b strings.Builder
	for i, l := range lines {
		if i > 0 && !l.on {
			b.WriteByte('\n')
		}
		b.WriteString(l.text)
	}
	out := make([][]kinded, len(lines))
	n, left, count := 0, len(lines[0].text), 0
	colours(b.String(), func(kind, s string) {
		for s != "" {
			for left == 0 && n+1 < len(lines) {
				n++
				left = len(lines[n].text)
				if !lines[n].on {
					s = s[1:] // the \n
				}
				if s == "" {
					return
				}
			}
			take := min(left, len(s))
			if take == 0 {
				return
			}
			if kind != "" {
				count++
			}
			if count <= partsMost {
				out[n] = append(out[n], kinded{kind, s[:take]})
			}
			s, left = s[take:], left-take
		}
	})
	return out
}

func unixEnds(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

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
		s = unixEnds(s)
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

func messageText(m Message, body string) string {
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
	if body != "" {
		b.WriteString("\n\n" + body)
	}
	return b.String()
}

// niceBody is a body for the eye: one long line would only say that something
// changed.
func niceBody(body *string) string {
	if body == nil {
		return ""
	}
	var b strings.Builder
	if indent(&b, *body) {
		return b.String()
	}
	return unixEnds(*body)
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

// compared is all of now, and what is gone of was; was nil: nothing is new.
func compared(was, now []line) []Shown {
	added := "+"
	if was == nil {
		added = ""
	}
	out := make([]Shown, 0, len(now)+len(was)/8)
	n := 0
	add := func(kind string, lines []line) {
		for _, l := range lines {
			s := Shown{Kind: kind, Text: l.text}
			if kind != "-" && !l.on {
				n++
				s.Number = n
			}
			out = append(out, s)
		}
	}
	i, j := 0, 0
	for _, p := range common(was, now) {
		add("-", was[i:p.was])
		add(added, now[j:p.now])
		add("", now[p.now:p.now+p.n])
		i, j = p.was+p.n, p.now+p.n
	}
	add("-", was[i:])
	add(added, now[j:])
	return out
}

// run is n lines that are the same in both texts.
type run struct{ was, now, n int }

// common finds what stayed, in its order: the most lines there can be (E. W.
// Myers, "An O(ND) Difference Algorithm and Its Variations", 1986), or none
// between the first and the last change if there are more than changesMost.
func common(was, now []line) []run {
	start := 0
	for start < len(was) && start < len(now) && was[start] == now[start] {
		start++
	}
	end := 0
	for end < len(was)-start && end < len(now)-start && was[len(was)-1-end] == now[len(now)-1-end] {
		end++
	}
	numbers := map[line]int32{}
	number := func(lines []line) []int32 {
		out := make([]int32, len(lines))
		for i, l := range lines {
			k, ok := numbers[l]
			if !ok {
				k = int32(len(numbers))
				numbers[l] = k
			}
			out[i] = k
		}
		return out
	}
	a, b := number(was[start:len(was)-end]), number(now[start:len(now)-end])
	last := run{len(was) - end, len(now) - end, end}

	// ends[d][k+d] is how far in a one gets with d changes when k = x - y.
	var ends [][]int32
	x, y := 0, 0
	found := len(a) == 0 || len(b) == 0
	for d := 0; !found; d++ {
		if d > changesMost {
			return []run{{0, 0, start}, last}
		}
		row := make([]int32, 2*d+1)
		for k := -d; k <= d; k += 2 {
			switch {
			case d == 0:
				x = 0
			case k == -d || k != d && ends[d-1][k-1+d-1] < ends[d-1][k+1+d-1]:
				x = int(ends[d-1][k+1+d-1])
			default:
				x = int(ends[d-1][k-1+d-1]) + 1
			}
			// Beyond the end of one of them there is nothing.
			for y = x - k; x < len(a) && y < len(b) && a[x] == b[y]; y = x - k {
				x++
			}
			row[k+d] = int32(x)
			if x >= len(a) && y >= len(b) {
				found = true
				break
			}
		}
		ends = append(ends, row)
	}
	out := []run{last}
	for d := len(ends) - 1; d >= 0; d-- {
		// Where the way with d changes began to be the same.
		from := 0
		k := x - y
		if d > 0 {
			if k == -d || k != d && ends[d-1][k-1+d-1] < ends[d-1][k+1+d-1] {
				from = int(ends[d-1][k+1+d-1])
			} else {
				from = int(ends[d-1][k-1+d-1]) + 1
			}
		}
		if n := x - from; n > 0 {
			out = append(out, run{start + from, start + from - k, n})
		}
		if d > 0 {
			if k == -d || k != d && ends[d-1][k-1+d-1] < ends[d-1][k+1+d-1] {
				x, y = from, from-k-1
			} else {
				x, y = from-1, from-k
			}
		}
	}
	out = append(out, run{0, 0, start})
	slices.Reverse(out)
	return out
}

// some leaves lines of a long message out: first those far from a change, then
// the end of many that changed.
func some(lines []Shown) []Shown {
	if len(lines) <= linesMost {
		return lines
	}
	keep := make([]bool, len(lines))
	for i := range min(len(lines), linesMost/6) {
		keep[i] = true
	}
	const near = 5
	left := linesMost - linesMost/6
	for i, in := 0, 0; i < len(lines) && left > 0; i++ {
		if lines[i].Kind == "" {
			in = 0
			continue
		}
		if i > 0 && lines[i].Kind != lines[i-1].Kind {
			in = 0
		}
		if in++; in > linesMost/6 {
			continue
		}
		for j := max(0, i-near); j <= min(len(lines)-1, i+near); j++ {
			if !keep[j] && (lines[j].Kind == "" || j == i) {
				keep[j] = true
				left--
			}
		}
	}
	for i := 0; i < len(lines) && left > 0; i++ {
		if !keep[i] && lines[i].Kind == "" {
			keep[i] = true
			left--
		}
	}
	out := make([]Shown, 0, linesMost+linesMost/6)
	for i := 0; i < len(lines); {
		if keep[i] {
			out = append(out, lines[i])
			i++
			continue
		}
		from := i
		for i < len(lines) && !keep[i] && lines[i].Kind == lines[from].Kind {
			i++
		}
		if n := len(out); len(out) >= 2*linesMost {
			out = append(out[:n:n], Shown{Kind: lines[from].Kind, Text: fmt.Sprintf("… (+%d)", len(lines)-from)})
			break
		}
		out = append(out, Shown{Kind: lines[from].Kind, Text: fmt.Sprintf("… (+%d)", i-from)})
	}
	return out
}

// cut shortens long lines of a message: those that changed to where they
// differ from the one that is most like them.
func cut(lines []Shown) []Shown {
	texts := map[string][]string{}
	for _, l := range lines {
		if l.Kind != "" {
			texts[l.Kind] = append(texts[l.Kind], l.Text)
		}
	}
	other := map[string]string{"+": "-", "-": "+"}
	for i, l := range lines {
		if len(l.Text) <= lineMost {
			continue
		}
		at := 0
		for _, t := range texts[other[l.Kind]] {
			at = max(at, same(l.Text, t))
		}
		lines[i].Text, lines[i].runs = around(l.Text, at), nil
	}
	return lines
}

// same is how many bytes at the start of both are the same.
func same(a, b string) int {
	n := min(len(a), len(b))
	const step = 256 // the runtime compares faster than a loop
	i := 0
	for i+step <= n && a[i:i+step] == b[i:i+step] {
		i += step
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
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
		at := 0
		for _, r := range lines[i].runs {
			s, _ := visible(r.text)
			n := paint.Units(s)
			if r.kind != "" {
				lines[i].Parts = append(lines[i].Parts, paint.Part{Start: at, Len: n, Kind: r.kind})
			}
			at += n
		}
		lines[i].runs = nil
	}
	return lines
}

// odd reports whether nothing, only a blank, or something unknown is seen of
// r, or whether it changes how others are seen.
func odd(r rune) bool {
	switch {
	case r == ' ' || r == '\t':
		return false
	case !unicode.IsGraphic(r) || unicode.Is(unicode.Zs, r) || r == 0x2800 || r == 0x16FE4 || r == 0x1D159:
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
