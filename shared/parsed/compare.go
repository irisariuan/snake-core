package parsed

import (
	"bytes"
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
	add := func(part string, a, b []string, cut bool) {
		if lines := compare(a, b, cut); lines != nil {
			out = append(out, Change{Of: of, Part: part, Lines: lines, Cut: cut})
		}
	}
	one := func(part, a, b string) {
		if a != b {
			add(part, []string{a}, []string{b}, false)
		}
	}
	if of == "request" {
		one("method", came.Method, went.Method)
		one("address", came.URL, went.URL)
	} else if came.Status != went.Status {
		if came.Status == 0 { // no answer came
			add("status", nil, []string{strconv.Itoa(went.Status)}, false)
		} else {
			one("status", strconv.Itoa(came.Status), strconv.Itoa(went.Status))
		}
	}
	add("headers", came.Headers, went.Headers, false)
	if came.Body != went.Body && came.State != inspect.BodyMissing && went.State != inspect.BodyMissing {
		a, b := came.Body, went.Body
		cut := came.State == inspect.BodyCut || went.State == inspect.BodyCut
		if pa, ok := pretty(a); ok && !cut {
			if pb, ok := pretty(b); ok && pa != pb { // else only its spaces differ
				a, b = pa, pb
			}
		}
		add("body", split(a), split(b), cut)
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
func pretty(s string) (string, bool) {
	if t := strings.TrimSpace(s); t == "" || t[0] != '{' && t[0] != '[' {
		return s, false
	}
	var b bytes.Buffer
	if json.Indent(&b, []byte(s), "", "  ") != nil {
		return s, false
	}
	return b.String(), true
}

// edit is a stretch of two lists: a[A0:A1] became b[B0:B1].
type edit struct{ A0, A1, B0, B1 int }

func compare(a, b []string, cut bool) []Line {
	edits := diff(a, b)
	if cut {
		edits = started(edits, len(a), len(b))
	}
	if len(edits) == 0 {
		return nil
	}
	var out []Line
	at := 0 // in a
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
				p, q := within(a[e.A0+i], b[e.B0+i], cut && e.A0+i == len(a)-1 && e.B0+i == len(b)-1)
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
	same(len(a), true)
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

// started leaves out what stands only at the end of one of two starts: they
// are not cut at the same place.
func started(edits []edit, a, b int) []edit {
	if n := len(edits); n > 1 {
		if e := edits[n-1]; e.A1 == a && e.B1 == b && (e.A0 == e.A1 || e.B0 == e.B1) {
			return edits[:n-1]
		}
	}
	return edits
}

// within compares two lines word by word. cut: both are only the start.
func within(a, b string, cut bool) (p, q []Piece) {
	x, y := words(a), words(b)
	at, bt := 0, 0
	edits := diff(x, y)
	if cut {
		edits = started(edits, len(x), len(y))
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
	return same(p, x[at:], len(edits) == 0, true), same(q, y[bt:], len(edits) == 0, true)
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
// Algorithm and Its Variations"). With more than compareSteps differences
// all between the first and the last is one.
func diff(a, b []string) []edit {
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	whole := edit{head, len(a) - tail, head, len(b) - tail}
	a, b = a[head:len(a)-tail], b[head:len(b)-tail]
	switch {
	case len(a) == 0 && len(b) == 0:
		return nil
	case len(a) == 0 || len(b) == 0:
		return []edit{whole}
	}
	most := min(len(a)+len(b), compareSteps)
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
			for x < len(a) && x-k < len(b) && x >= 0 && x-k >= 0 && a[x] == b[x-k] {
				x++
			}
			v[mid+k] = x
			if x >= len(a) && x-k >= len(b) {
				return trace(steps, len(a), len(b), head)
			}
		}
	}
	return []edit{whole}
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
