package parsed

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// Change is what became of one part of a message on its way. Lines show it
// one below the other, a changed line as the old one and then the new one.
type Change struct {
	Of    string `json:"of"`   // "request" or "answer"
	Part  string `json:"part"` // "address", "method", "status", "headers" or "body"
	Lines []Line `json:"lines"`
	// Cut: only the start of the body is known, so more may have changed.
	Cut bool `json:"cut,omitempty"`
}

// Line is a line that came ("old"), one that was passed on ("new"), or both
// (""). "skip" stands for N lines that did not change, "more" for changes that
// are left out because there are too many.
type Line struct {
	Kind   string  `json:"kind,omitempty"`
	N      int     `json:"n,omitempty"`
	Pieces []Piece `json:"pieces,omitempty"`
}

// Piece is a piece of a line. Changed: it is what is different in it.
type Piece struct {
	Text    string `json:"text"`
	Changed bool   `json:"changed,omitempty"`
}

const (
	compareLines = 400  // of a part that are shown
	compareText  = 2000 // letters of a changed piece
	compareSame  = 60   // letters around it
	compareSteps = 400  // differences that are told apart
	compareEdits = 1000 // changes of a part that are told apart within lines
	around       = 2    // lines shown around a change
)

// Changes is what rules, extensions and the person changed of an event.
func Changes(e inspect.Event) []Change {
	if !e.HasContent || e.Before == nil && e.Went == "" {
		return nil
	}
	out := Compare("request", e.Request(true), e.Request(false))
	came, ok := e.Answer(true)
	if went, _ := e.Answer(false); ok {
		out = append(out, Compare("answer", came, went)...)
	}
	return out
}

// Compare says what differs between a request ("request") or an answer
// ("answer") as it came and as it was passed on.
func Compare(of string, came, went inspect.Side) []Change {
	var out []Change
	add := func(part string, a, b []string) {
		if lines := compare(a, b, false, false); lines != nil {
			out = append(out, Change{Of: of, Part: part, Lines: lines})
		}
	}
	one := func(part, a, b string) {
		if a != b {
			add(part, []string{a}, []string{b})
		}
	}
	if of == "request" {
		one("method", came.Method, went.Method)
		one("address", came.URL, went.URL)
	} else if came.Status != went.Status {
		if came.Status == 0 { // no answer came
			add("status", nil, []string{strconv.Itoa(went.Status)})
		} else {
			one("status", strconv.Itoa(came.Status), strconv.Itoa(went.Status))
		}
	}
	add("headers", came.Headers, went.Headers)
	if came.Body != went.Body && came.State != inspect.BodyMissing && went.State != inspect.BodyMissing {
		a, b := came.Body, went.Body
		cut := came.State == inspect.BodyCut || went.State == inspect.BodyCut
		if pa, ok := pretty(a); ok && !cut {
			if pb, ok := pretty(b); ok && pa != pb { // else only its spaces differ
				a, b = pa, pb
			}
		}
		if lines := compare(split(a), split(b), came.State == inspect.BodyCut, went.State == inspect.BodyCut); lines != nil {
			out = append(out, Change{Of: of, Part: "body", Lines: lines, Cut: cut})
		}
	}
	return out
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// pretty writes JSON one value a line: most of it is sent as one long line.
// Not if that makes it much longer: a site may nest it thousands deep.
func pretty(s string) (string, bool) {
	if t := strings.TrimSpace(s); t == "" || t[0] != '{' && t[0] != '[' || !json.Valid([]byte(s)) {
		return s, false
	}
	var b strings.Builder
	most := 4*len(s) + 4<<10
	depth := 0
	line := func() {
		b.WriteByte('\n')
		for range min(depth, deepest) {
			b.WriteString("  ")
		}
	}
	for i := 0; i < len(s); i++ {
		if b.Len() > most {
			return s, false
		}
		switch c := s[i]; {
		case space(c):
		case c == '"':
			from := i
			for i++; s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
			b.WriteString(s[from : i+1])
		case c == '{', c == '[':
			b.WriteByte(c)
			for i+1 < len(s) && space(s[i+1]) {
				i++
			}
			if s[i+1] == c+2 { // it is empty
				i++
				b.WriteByte(c + 2)
				continue
			}
			depth++
			line()
		case c == '}', c == ']':
			depth--
			line()
			b.WriteByte(c)
		case c == ',':
			b.WriteByte(c)
			line()
		case c == ':':
			b.WriteString(": ")
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// edit is a stretch of two lists: a[A0:A1] became b[B0:B1].
type edit struct{ A0, A1, B0, B1 int }

// compare says what differs between a and b. cutA, cutB: only the start of it
// is known, up to somewhere in its last line.
func compare(a, b []string, cutA, cutB bool) []Line {
	edits, end, _ := diff(a, b, cutA, cutB)
	if len(edits) == 0 {
		return nil
	}
	var out []Line
	at := 0 // in a
	left := compareEdits
	same := func(to int, last bool) {
		n := to - at
		head, tail := around, around
		if at == 0 {
			head = 0
		}
		if last {
			tail = 0
		}
		if n <= head+tail+1 {
			head, tail = n, 0
		}
		for _, l := range a[at : at+head] {
			out = append(out, Line{Pieces: plainPiece(l)})
		}
		if skip := n - head - tail; skip > 0 {
			out = append(out, Line{Kind: "skip", N: skip})
		}
		for _, l := range a[to-tail : to] {
			out = append(out, Line{Pieces: plainPiece(l)})
		}
		at = to
	}
	for _, e := range edits {
		if len(out) >= compareLines {
			return append(out, Line{Kind: "more"})
		}
		same(e.A0, false)
		pairs := min(e.A1-e.A0, e.B1-e.B0)
		var news []Line
		for i := range max(e.A1-e.A0, e.B1-e.B0) {
			if i >= compareLines {
				news = append(news, Line{Kind: "more"})
				break
			}
			if i < pairs {
				p, q := within(a[e.A0+i], b[e.B0+i], cutA && e.A0+i == len(a)-1, cutB && e.B0+i == len(b)-1, &left)
				out, news = append(out, Line{Kind: "old", Pieces: p}), append(news, Line{Kind: "new", Pieces: q})
				continue
			}
			if e.A0+i < e.A1 {
				out = append(out, Line{Kind: "old", Pieces: changedPiece(a[e.A0+i])})
			}
			if e.B0+i < e.B1 {
				news = append(news, Line{Kind: "new", Pieces: changedPiece(b[e.B0+i])})
			}
		}
		out = append(out, news...)
		at = e.A1
	}
	same(end, true) // whether what follows changed is not known
	return out
}

func plainPiece(s string) []Piece   { return []Piece{{Text: drawn(s, compareText)}} }
func changedPiece(s string) []Piece { return []Piece{{Text: drawn(s, compareText), Changed: true}} }

// drawn is what an app draws of a text: its start, and what does not show
// written out.
func drawn(s string, most int) string {
	s = strings.TrimSuffix(s, "\r")
	if len(s) > most {
		for most > 0 && !utf8.RuneStart(s[most]) {
			most--
		}
		return clean(s[:most]) + "…"
	}
	return clean(s)
}

// within compares two lines word by word. cutA, cutB: it is only the start.
// left: how many more changes may be told apart.
func within(a, b string, cutA, cutB bool, left *int) (p, q []Piece) {
	x, y := words(a), words(b)
	at, bt := 0, 0
	edits, endX, endY := diff(x, y, cutA, cutB)
	if *left -= len(edits); *left < 0 {
		return changedPiece(a), changedPiece(b)
	}
	for i, e := range edits {
		p, q = same(p, x[at:e.A0], i == 0, false), same(q, y[bt:e.B0], i == 0, false)
		if e.A1 > e.A0 {
			p = append(p, changedPiece(strings.Join(x[e.A0:e.A1], ""))...)
		}
		if e.B1 > e.B0 {
			q = append(q, changedPiece(strings.Join(y[e.B0:e.B1], ""))...)
		}
		at, bt = e.A1, e.B1
	}
	p, q = same(p, x[at:endX], len(edits) == 0, true), same(q, y[bt:endY], len(edits) == 0, true)
	if endX < len(x) {
		p = append(p, Piece{Text: "…"})
	}
	if endY < len(y) {
		q = append(q, Piece{Text: "…"})
	}
	return p, q
}

// same adds what did not change, without its middle if it is long.
func same(p []Piece, words []string, first, last bool) []Piece {
	s := strings.Join(words, "")
	if s == "" {
		return p
	}
	if len(s) <= 3*compareSame {
		return append(p, Piece{Text: clean(s)})
	}
	i, j := compareSame, len(s)-compareSame
	for !utf8.RuneStart(s[i]) {
		i--
	}
	for !utf8.RuneStart(s[j]) {
		j++
	}
	head, tail := s[:i], s[j:]
	if first {
		head = ""
	}
	if last {
		tail = ""
	}
	return append(p, Piece{Text: clean(head) + "…" + clean(tail)})
}

// words cuts a line into words, numbers and single other characters.
func words(s string) (out []string) {
	from, word := 0, false
	for i, r := range s {
		w := r == '_' || r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
		if i > from && !(w && word) {
			out = append(out, s[from:i])
			from = i
		}
		word = w
	}
	if from < len(s) {
		out = append(out, s[from:])
	}
	return out
}

// diff is the shortest way from a to b (E. Myers, "An O(ND) Difference
// Algorithm and Its Variations"). After compareSteps differences all that is
// left is one.
//
// cutA, cutB: only the start of it is known, up to somewhere in its last
// piece. What the other one has after that is in no edit, as nobody knows
// whether it differs. What was compared ends at endA and endB.
func diff(a, b []string, cutA, cutB bool) (edits []edit, endA, endB int) {
	same := func(i, j int) bool {
		return a[i] == b[j] || cutA && i == len(a)-1 && strings.HasPrefix(b[j], a[i]) || cutB && j == len(b)-1 && strings.HasPrefix(a[i], b[j])
	}
	edits = shortest(len(a), len(b), same)
	if !cutA && !cutB {
		return edits, len(a), len(b)
	}
	// Which of several equal pieces is the new one is open. It is taken to be
	// the last: so what comes behind a cut end is one edit there, also if the
	// ends are the same by chance.
	out := edits[:0]
	for i, e := range edits {
		if n := len(out); n > 0 && out[n-1].A1 == e.A0 && out[n-1].B1 == e.B0 {
			out[n-1].A1, out[n-1].B1 = e.A1, e.B1
			e, out = out[n-1], out[:n-1]
		}
		for (e.A0 == e.A1) != (e.B0 == e.B1) && e.A1 < len(a) && e.B1 < len(b) && (i+1 == len(edits) || e.A1 < edits[i+1].A0 || e.B1 < edits[i+1].B0) && same(e.A0, e.B0) {
			e = edit{e.A0 + 1, e.A1 + 1, e.B0 + 1, e.B1 + 1}
		}
		out = append(out, e)
	}
	n := len(out)
	if n > 0 { // the same for one with pieces on both sides
		e := &out[n-1]
		pairs := min(e.A1-e.A0, e.B1-e.B0)
		i, j := e.A0+pairs, e.B0+pairs
		for pairs > 0 && i < len(a) && j < len(b) && same(i, j) {
			i, j = i+1, j+1
		}
		if i > e.A0+pairs && (i == len(a) && cutA || j == len(b) && cutB) {
			e.A1, e.B1 = e.A0+pairs, e.B0+pairs
			return out, i, j
		}
	}
	if n == 0 || out[n-1].A1 != len(a) || out[n-1].B1 != len(b) {
		return out, len(a), len(b)
	}
	e := &out[n-1]
	pairs := min(e.A1-e.A0, e.B1-e.B0)
	if cutA {
		e.B1 = e.B0 + pairs
	}
	if cutB {
		e.A1 = e.A0 + pairs
	}
	if endA, endB = e.A1, e.B1; e.A0 == e.A1 && e.B0 == e.B1 {
		out = out[:n-1]
	}
	return out, endA, endB
}

// shortest is the way between two lists of n and m pieces.
func shortest(n, m int, same func(i, j int) bool) []edit {
	head := 0
	for head < n && head < m && same(head, head) {
		head++
	}
	tail := 0
	for tail < n-head && tail < m-head && same(n-1-tail, m-1-tail) {
		tail++
	}
	whole := edit{head, n - tail, head, m - tail}
	n, m = n-tail-head, m-tail-head
	switch {
	case n == 0 && m == 0:
		return nil
	case n == 0 || m == 0:
		return []edit{whole}
	}
	most := min(n+m, compareSteps)
	v := make([]int, 2*most+3) // v[most+1+k]: how far in a on the diagonal k
	var steps [][]int
	mid := most + 1
	for d := 0; d <= most; d++ {
		steps = append(steps, append([]int(nil), v[mid-d-1:mid+d+2]...))
		for k := -d; k <= d; k += 2 {
			x := v[mid+k-1] + 1
			if k == -d || k != d && v[mid+k-1] < v[mid+k+1] {
				x = v[mid+k+1]
			}
			for x < n && x-k < m && x-k >= 0 && same(head+x, head+x-k) {
				x++
			}
			v[mid+k] = x
			if x >= n && x-k >= m {
				return trace(steps, n, m, head)
			}
		}
	}
	// What is known of the way that got furthest, and the rest as one.
	x, y := 0, 0
	for k := -most; k <= most; k += 2 {
		if i := v[mid+k]; i <= n && i-k >= 0 && i-k <= m && 2*i-k > x+y {
			x, y = i, i-k
		}
	}
	if x+y == 0 {
		return []edit{whole}
	}
	out, rest := trace(steps, x, y, head), edit{x + head, whole.A1, y + head, whole.B1}
	if n := len(out); n > 0 && out[n-1].A1 == rest.A0 && out[n-1].B1 == rest.B0 {
		out[n-1].A1, out[n-1].B1 = rest.A1, rest.B1
		return out
	}
	return append(out, rest)
}

// trace walks back through the steps of diff.
func trace(steps [][]int, x, y, head int) []edit {
	var out []edit // the last first
	for d := len(steps) - 1; d > 0; d-- {
		v := func(k int) int { return steps[d][d+1+k] }
		k := x - y
		from := k - 1
		if k == -d || k != d && v(k-1) < v(k+1) {
			from = k + 1
		}
		px := v(from)
		py := px - from
		// One line of a or b, and then what is the same.
		e := edit{px, px, py, py}
		if from < k {
			e.A1++
		} else {
			e.B1++
		}
		e = edit{e.A0 + head, e.A1 + head, e.B0 + head, e.B1 + head}
		if n := len(out); n > 0 && out[n-1].A0 == e.A1 && out[n-1].B0 == e.B1 {
			out[n-1].A0, out[n-1].B0 = e.A0, e.B0
		} else {
			out = append(out, e)
		}
		x, y = px, py
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
