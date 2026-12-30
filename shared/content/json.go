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
// with a dot, and $ for the document itself. For Protobuf see protoPath.
type Field []step

type step struct {
	name    string
	index   int // of an array; -1: name is no number
	any     bool
	bracket bool // it stood in [ ]
}

const (
	maxField = 512 // bytes of its text
	maxSteps = 32
)

var (
	ErrField     = errors.New(`write a field as in user.name, items[0].price or items.*.price, and '"a.b"' for a name with a dot`)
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
		return nil, ErrField
	}
	for first := true; s != ""; first = false {
		bracket := s[0] == '['
		switch {
		case bracket:
			s = s[1:]
		case !first && s[0] != '.':
			return nil, ErrField
		case !first:
			s = s[1:]
		}
		st := step{index: -1, bracket: bracket}
		if strings.HasPrefix(s, `"`) {
			n := stringEnd([]byte(s), 0)
			if n < 0 || json.Unmarshal([]byte(s[:n]), &st.name) != nil {
				return nil, ErrField
			}
			s = s[n:]
		} else {
			n := strings.IndexAny(s, `.[]"`)
			if n < 0 {
				n = len(s)
			}
			if n == 0 {
				return nil, ErrField
			}
			st.name, s = s[:n], s[n:]
			st.any = st.name == "*"
			i, err := strconv.Atoi(st.name)
			if err == nil && strconv.Itoa(i) == st.name && i >= 0 {
				st.index = i
			}
			if bracket && !st.any && st.index < 0 {
				return nil, ErrField
			}
		}
		if bracket {
			if !strings.HasPrefix(s, "]") {
				return nil, ErrField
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
// {"a":1}), and anything else is a text. If it stood in quotation marks, only
// an object or a list is JSON.
func JSONValue(s string, quoted bool) string {
	if t := strings.TrimSpace(s); json.Valid([]byte(s)) && (!quoted || t[0] == '{' || t[0] == '[') {
		return t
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
// when doc is no JSON, or has more than maxPlaces.
func (r *Rule) EditJSON(doc []byte) (out []byte, n int) {
	if !json.Valid(doc) {
		return doc, 0
	}
	e := jsonEdit{r: r, b: doc}
	e.value(e.space(0), *r.Field)
	if e.n == 0 || e.over {
		return doc, 0
	}
	if r.Spare != nil && r.Spare.Add(-int64(e.more)) < 0 {
		r.Spare.Store(-1)
		return doc, 0
	}
	out = make([]byte, 0, len(doc)+e.more)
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
	more int  // bytes put in
	over bool // too many places
}

// A site says how many places a field has: they are not to take much memory.
const (
	maxPlaces = 10000
	maxMore   = 2 << 20
)

type jsonCut struct {
	from, to int
	with     string
}

func (e *jsonEdit) cut(from, to int, with string) {
	e.more += len(with)
	if e.over = e.over || len(e.cuts) == maxPlaces || e.more > maxMore; !e.over {
		e.cuts = append(e.cuts, jsonCut{from, to, with})
	}
}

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
	if !e.over && object && last && !found && !s.any && e.r.Action == Append {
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

// Documents over jsonSmall share jsonRoom for each direction: a phone gives a
// VPN little memory. An answer that finds no room passes as it is; an upload
// fails, as something in it may not be meant to reach the site.
const (
	jsonSmall = 64 << 10
	jsonRoom  = 6 << 20
)

var jsonKept = map[string]*atomic.Int64{Upload: {}, Download: {}}

var errNoRoom = errors.New("too many large JSON documents at once")

// documents is the stage of a rule with a Field. It holds each JSON document
// of the body until it is whole and edits it; one after another, as some
// sites send them, are edited one by one. It passes as it is what does not
// begin as a document, is not valid JSON or is longer than ScanLimit, with all
// that follows. What came of a document that was cut off is not passed on.
type documents struct {
	r    *Rule
	hit  func(*Rule)
	cut  *bool
	out  func([]byte) error
	buf  []byte // the document so far
	held int64  // of jsonKept

	depth    int // of brackets; 0: between documents
	str, esc bool
	begun    bool
	done     bool
	last     bool // of the body's stages of this kind
}

// reserve has n bytes counted in place of those so far.
func (d *documents) reserve(n int) (fits bool) {
	if n <= jsonSmall {
		n = 0
	}
	kept := jsonKept[d.r.Direction]
	if kept == nil {
		return true
	}
	more := int64(n) - d.held
	d.held = int64(n)
	return kept.Add(more) <= jsonRoom || more <= 0
}

func (d *documents) free() {
	d.buf = nil
	d.reserve(0)
}

func (d *documents) pass(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return d.out(b)
}

// stop passes on what is held, and everything from now on.
func (d *documents) stop(p []byte) error {
	b := append(d.buf, p...)
	d.done = true
	d.free()
	return d.pass(b)
}

func (d *documents) write(p []byte, eof bool) error {
	if d.done {
		return d.pass(p)
	}
	from := 0 // of p, not passed on or kept yet
	for i, c := range p {
		switch {
		case d.depth == 0:
			switch c {
			case '{', '[':
				if err := d.pass(p[from:i]); err != nil {
					return err
				}
				from, d.depth, d.begun = i, 1, true
			case ' ', '\t', '\r', '\n', 0x1e: // RFC 7464 has the last one
			case 0xef, 0xbb, 0xbf: // a byte order mark
				if d.begun {
					return d.stop(p[from:])
				}
			default:
				return d.stop(p[from:])
			}
		case d.esc:
			d.esc = false
		case d.str:
			d.esc, d.str = c == '\\', c != '"'
		case c == '"':
			d.str = true
		case c == '{' || c == '[':
			d.depth++
		case c == '}' || c == ']':
			if d.depth--; d.depth > 0 {
				continue
			}
			doc := append(d.buf, p[from:i+1]...)
			d.buf, from = nil, i+1
			if len(doc) <= ScanLimit {
				var n int
				doc, n = d.r.EditJSON(doc)
				for range n {
					d.hit(d.r)
				}
			}
			d.reserve(len(doc)) // until it is read: nothing more comes before
			if err := d.pass(doc); err != nil {
				return err
			}
			if !d.last {
				d.reserve(0) // the last one has it now
			}
		}
	}
	if d.depth == 0 {
		return d.pass(p[from:])
	}
	if eof {
		if *d.cut {
			d.free()
			return nil
		}
		return d.stop(p[from:])
	}
	d.buf = append(d.buf, p[from:]...)
	if len(d.buf) > ScanLimit {
		return d.stop(nil)
	}
	if !d.reserve(cap(d.buf)) {
		if d.r.Direction == Upload {
			d.done = true
			d.free()
			return errNoRoom
		}
		return d.stop(nil)
	}
	return nil
}
