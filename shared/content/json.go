package content

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
)

// A Field is a place in a JSON document: user.name, items[0].price,
// items.*.price (every item, or every field of an object), "a.b".c for names
// with a dot, and $ for the document itself.
type Field []step

type step struct {
	name  string
	index int // of an array; -1: name is no number
	any   bool
}

const (
	maxField = 512 // bytes of its text
	maxSteps = 32
)

var (
	errField     = errors.New(`write a field as in user.name, items[0].price or items.*.price, and "a.b" for a name with a dot`)
	errFieldLong = errors.New("the field is too long")
)

// ParseField reads a Field.
func ParseField(s string) (Field, error) {
	if len(s) > maxField {
		return nil, errFieldLong
	}
	f := Field{}
	if s == "$" {
		return f, nil
	}
	if strings.HasPrefix(s, "$.") || strings.HasPrefix(s, "$[") {
		s = strings.TrimPrefix(s[1:], ".")
	}
	if s == "" {
		return nil, errField
	}
	for first := true; s != ""; first = false {
		bracket := s[0] == '['
		switch {
		case bracket:
			s = s[1:]
		case !first && s[0] != '.':
			return nil, errField
		case !first:
			s = s[1:]
		}
		st := step{index: -1}
		if strings.HasPrefix(s, `"`) {
			n := stringEnd([]byte(s), 0)
			if n < 0 || json.Unmarshal([]byte(s[:n]), &st.name) != nil {
				return nil, errField
			}
			s = s[n:]
		} else {
			n := strings.IndexAny(s, `.[]"`)
			if n < 0 {
				n = len(s)
			}
			if n == 0 {
				return nil, errField
			}
			st.name, s = s[:n], s[n:]
			st.any = st.name == "*"
			i, err := strconv.Atoi(st.name)
			if err == nil && strconv.Itoa(i) == st.name && i >= 0 {
				st.index = i
			}
			if bracket && !st.any && st.index < 0 {
				return nil, errField
			}
		}
		if bracket {
			if !strings.HasPrefix(s, "]") {
				return nil, errField
			}
			s = s[1:]
		}
		if f = append(f, st); len(f) > maxSteps {
			return nil, errFieldLong
		}
	}
	return f, nil
}

// JSONValue is a value as it is written in a rule: JSON (5, true, null,
// "5", {"a":1}), and anything else is a text.
func JSONValue(s string) string {
	if json.Valid([]byte(s)) {
		return strings.TrimSpace(s)
	}
	return quoteJSON(s)
}

func quoteJSON(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a string always can be
	return strings.TrimSuffix(b.String(), "\n")
}

// EditJSON does what a rule with a Field says to a JSON document, and leaves
// every other byte of it as it is. n is how many places it changed; 0 also
// when doc is no JSON.
func (r *Rule) EditJSON(doc []byte) (out []byte, n int) {
	if !json.Valid(doc) {
		return doc, 0
	}
	e := jsonEdit{r: r, b: doc}
	e.value(e.space(0), *r.Field)
	if e.n == 0 {
		return doc, 0
	}
	size := len(doc)
	for _, c := range e.cuts {
		size += len(c.with)
	}
	if size > 4*ScanLimit {
		return doc, 0 // a small document with very many places
	}
	out = make([]byte, 0, size)
	pos := 0
	for _, c := range e.cuts {
		out = append(append(out, doc[pos:c.from]...), c.with...)
		pos = c.to
	}
	return append(out, doc[pos:]...), e.n
}

// jsonEdit collects the changes to b, which is valid JSON.
type jsonEdit struct {
	r    *Rule
	b    []byte
	cuts []jsonCut // in their order
	n    int
}

type jsonCut struct {
	from, to int
	with     string
}

func (e *jsonEdit) cut(from, to int, with string) { e.cuts = append(e.cuts, jsonCut{from, to, with}) }

func (e *jsonEdit) space(i int) int {
	for i < len(e.b) && (e.b[i] == ' ' || e.b[i] == '\t' || e.b[i] == '\n' || e.b[i] == '\r') {
		i++
	}
	return i
}

// stringEnd is behind the string that begins at i; -1: it does not end.
func stringEnd(b []byte, i int) int {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

// end is behind the value that begins at i.
func (e *jsonEdit) end(i int) int {
	switch e.b[i] {
	case '"':
		return stringEnd(e.b, i)
	case '{', '[':
		for depth := 0; ; i++ {
			switch e.b[i] {
			case '"':
				i = stringEnd(e.b, i) - 1
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return i + 1
				}
			}
		}
	}
	for i < len(e.b) && !strings.ContainsRune(",]} \t\r\n", rune(e.b[i])) {
		i++
	}
	return i
}

// value goes on with the rest of the field in the value at i, and returns
// where that ends.
func (e *jsonEdit) value(i int, rest Field) int {
	if len(rest) == 0 {
		if e.r.Action == Append {
			return e.join(i)
		}
		end := e.end(i)
		e.cut(i, end, e.r.Replace)
		e.n++
		return end
	}
	if e.b[i] != '{' && e.b[i] != '[' {
		return e.end(i)
	}
	object := e.b[i] == '{'
	s, last := rest[0], len(rest) == 1
	remove := last && e.r.Action == Replace && e.r.Remove
	found := false
	// first is where the first member begins, kept where the last one that
	// stays ends (0: none yet), gone where those began that go before any.
	first, kept, prev := 0, 0, 0
	open := i
	i = e.space(i + 1)
	for at := 0; e.b[i] != '}' && e.b[i] != ']'; at++ {
		begin, is := i, s.any || !object && s.index == at
		if object {
			end := stringEnd(e.b, i)
			if !is {
				is = e.key(e.b[i:end]) == s.name
			}
			i = e.space(e.space(end) + 1) // the colon
		}
		if first == 0 {
			first = begin
		}
		found = found || is
		switch {
		case is && remove:
			if i = e.end(i); kept > 0 {
				e.cut(prev, i, "")
			}
			e.n++
		default:
			if remove && kept == 0 && begin > first {
				e.cut(first, begin, "") // those before it go
			}
			if is {
				i = e.value(i, rest[1:])
			} else {
				i = e.end(i)
			}
			kept = i
		}
		prev = i
		if i = e.space(i); e.b[i] == ',' {
			i = e.space(i + 1)
		}
	}
	if remove && kept == 0 && prev > 0 {
		e.cut(first, prev, "") // all of them
	}
	if object && last && !found && !s.any && e.r.Action == Append {
		member := quoteJSON(s.name) + ":" + e.r.Replace
		if prev > 0 {
			e.cut(prev, prev, ","+member)
		} else {
			e.cut(open+1, open+1, member)
		}
		e.n++
	}
	return i + 1
}

// join puts the value at the end of the array at i. Anything else stays.
func (e *jsonEdit) join(i int) int {
	end := e.end(i)
	if e.b[i] != '[' {
		return end
	}
	if e.space(i+1) == end-1 {
		e.cut(i+1, i+1, e.r.Replace)
	} else {
		at := end - 1
		for strings.ContainsRune(" \t\r\n", rune(e.b[at-1])) {
			at--
		}
		e.cut(at, at, ","+e.r.Replace)
	}
	e.n++
	return end
}

func (e *jsonEdit) key(quoted []byte) string {
	if bytes.IndexByte(quoted, '\\') < 0 {
		return string(quoted[1 : len(quoted)-1])
	}
	var s string
	_ = json.Unmarshal(quoted, &s) // it is valid
	return s
}

// jsonRoom is how much of the documents being edited may be kept at once: a
// phone gives a VPN little memory. One that finds no room passes as it is.
const jsonRoom = 8 << 20

var jsonKept atomic.Int64

// fielded is the stage of a rule with a Field: it takes the whole document,
// up to ScanLimit, and passes a longer one, or what is no JSON, as it is.
func fielded(r *Rule, hit func(*Rule), cut *bool, out func([]byte) error) (write func([]byte, bool) error, free func()) {
	var buf []byte
	done, held := false, int64(0)
	free = func() {
		jsonKept.Add(-held)
		buf, held = nil, 0
	}
	return func(p []byte, eof bool) error {
		if done {
			if len(p) == 0 {
				return nil
			}
			return out(p)
		}
		buf = append(buf, p...)
		if n := int64(cap(buf)) - held; n > 0 {
			held += n
			jsonKept.Add(n)
		}
		start := bytes.TrimLeft(buf, " \t\r\n")
		is := len(start) == 0 || start[0] == '{' || start[0] == '['
		if is && !eof && len(buf) < ScanLimit && jsonKept.Load() <= jsonRoom {
			return nil
		}
		b := buf
		done = true
		defer free()
		if is && eof && !*cut {
			var n int
			b, n = r.EditJSON(b)
			for range n {
				hit(r)
			}
		}
		if len(b) == 0 {
			return nil
		}
		return out(b)
	}, free
}
