package content

import (
	"bytes"
	"errors"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// ErrBlocked ends a message a block rule matched.
var ErrBlocked = errors.New("blocked by a content rule")

// maxWindow bounds how long a stage waits for a match to end.
const maxWindow = 64 << 10

// stage applies one rule to a stream. Write feeds it; what it lets
// through goes to out.
type stage struct {
	rule  *Rule
	out   func([]byte) error
	hit   func(*Rule) // called once per match
	buf   []byte
	low   []byte // buf in ASCII lower case, for a plain pattern
	seen  int    // bytes taken so far
	done  bool
	block bool
}

// write takes more of the stream. eof: nothing follows.
func (s *stage) write(p []byte, eof bool) error {
	if s.block {
		return ErrBlocked
	}
	if s.done {
		if len(p) == 0 {
			return nil
		}
		return s.out(p)
	}
	s.buf = append(s.buf, p...)
	s.seen += len(p)
	over := s.seen >= ScanLimit
	if s.rule.plain != nil {
		s.low = lowerASCII(s.low[:0], s.buf)
	}
	limit := len(s.buf) - s.held()
	if eof || over {
		limit = len(s.buf)
	}
	if limit <= 0 {
		return nil
	}
	pos := 0
	var outb []byte
	final := eof || over || !s.rule.Regex // a match of a plain text cannot become longer
	for pos < limit {
		loc := s.find(pos)
		if loc == nil || pos+loc[0] >= limit {
			break
		}
		if !final && pos+loc[1] > limit && len(s.buf)-(pos+loc[0]) < maxWindow {
			// The match reaches into the held end: more data may make
			// it longer ("id-12" before "345" arrives). Wait for it.
			limit = pos + loc[0]
			break
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += pos
			}
		}
		s.hit(s.rule)
		switch s.rule.Action {
		case Block:
			s.block = true
			s.buf = nil
			return ErrBlocked
		case Replace:
			outb = append(outb, s.buf[pos:loc[0]]...)
			outb = s.rule.expand(outb, s.buf, loc)
		default:
			outb = append(outb, s.buf[pos:loc[1]]...)
		}
		pos = loc[1]
	}
	if pos < limit {
		outb = append(outb, s.buf[pos:limit]...)
		pos = limit
	}
	s.buf = append(s.buf[:0], s.buf[pos:]...)
	if over || eof {
		s.done = true
		outb = append(outb, s.buf...)
		s.buf = nil
	}
	if len(outb) == 0 {
		return nil
	}
	return s.out(outb)
}

// chain runs a stream through the stages of several rules, in order.
type chain struct {
	first func(p []byte, eof bool) error
	cut   bool // it ends before its end: nothing is put there
	frees []func()
}

// newChain builds the stages for rules; sink receives the result.
func newChain(rules []*Rule, hit func(*Rule), sink func([]byte) error) *chain {
	return chainOf(rules, protobuf.None, "", hit, sink)
}

// chainOf is newChain for a body that is Protobuf in this format, whose frames
// are compressed with encoding.
func chainOf(rules []*Rule, format protobuf.Format, encoding string, hit func(*Rule), sink func([]byte) error) *chain {
	// Built from the last stage to the first: each one's output is the
	// next one's input.
	c := &chain{}
	stages := make([]func(p []byte, eof bool) error, len(rules))
	next := sink
	for i := len(rules) - 1; i >= 0; i-- {
		st := &stage{rule: rules[i], hit: hit, out: next}
		stages[i] = st.write
		if r := rules[i]; r.Field != nil {
			d := &documents{r: r, hit: hit, cut: &c.cut, out: next, last: len(c.frees) == 0}
			if stages[i] = d.write; format != protobuf.None {
				m := &messages{documents: *d, format: format, unzip: protobuf.Unzipper{Encoding: encoding}}
				d, stages[i] = &m.documents, m.write
			}
			c.frees = append(c.frees, d.free)
		} else if r.Action == Append {
			stages[i] = behind(r, hit, &c.cut, next)
		} else if r.Action != Block && r.Action != Replace {
			// It only counts: nothing waits for it.
			on := next
			st.out = func([]byte) error { return nil }
			stages[i] = func(p []byte, eof bool) error {
				_ = st.write(p, eof)
				if len(p) == 0 {
					return nil
				}
				err := on(p)
				if err != nil {
					_ = st.write(nil, true) // nothing follows: count what it still holds
				}
				return err
			}
		}
		write := stages[i]
		next = func(p []byte) error { return write(p, false) }
	}
	c.first = func(p []byte, eof bool) error {
		if err := next(p); err != nil || !eof {
			return err
		}
		for _, write := range stages { // what each one held back goes to the next
			if err := write(nil, true); err != nil {
				return err
			}
		}
		return nil
	}
	return c
}

func (c *chain) write(p []byte) error { return c.first(p, false) }
func (c *chain) close() error         { return c.first(nil, true) }

// end closes a stream that did not come whole.
func (c *chain) end() error {
	c.cut = true
	return c.close()
}

// free gives back what the stages keep, when nothing more comes.
func (c *chain) free() {
	for _, f := range c.frees {
		f()
	}
	c.frees = nil
}

// held is how much of the end of buf may be the start of a match.
func (s *stage) held() int {
	switch {
	case s.rule.Regex:
		return s.rule.hold
	case s.rule.plain == nil:
		for i := max(0, len(s.buf)-s.rule.hold); i < len(s.buf); i++ {
			if startsFold(s.buf[i:], s.rule.Pattern) {
				return len(s.buf) - i
			}
		}
		return 0
	}
	n := min(len(s.rule.plain)-1, len(s.low))
	for n > 0 && !bytes.HasSuffix(s.low, s.rule.plain[:n]) {
		n--
	}
	return n
}

// startsFold reports whether b, which may end within a letter, is the start
// of pattern, without regard to case, but not all of it.
func startsFold(b []byte, pattern string) bool {
	for _, want := range pattern {
		if !utf8.FullRune(b) {
			return true
		}
		r, n := utf8.DecodeRune(b)
		if r != want {
			f := unicode.SimpleFold(want)
			for f != want && f != r {
				f = unicode.SimpleFold(f)
			}
			if f != r {
				return false
			}
		}
		b = b[n:]
	}
	return false
}

// find returns the next match at or after pos, relative to pos.
func (s *stage) find(pos int) []int {
	if s.rule.plain == nil {
		if loc := s.rule.re.FindSubmatchIndex(s.buf[pos:]); loc == nil || loc[0] < loc[1] {
			return loc
		}
		// An empty match is nothing to act on: the first one that is not.
		for n := 2; ; n *= 2 {
			all := s.rule.re.FindAllSubmatchIndex(s.buf[pos:], n)
			for _, loc := range all[min(len(all), n/2):] {
				if loc[0] < loc[1] {
					return loc
				}
			}
			if len(all) < n {
				return nil
			}
		}
	}
	i := bytes.Index(s.low[pos:], s.rule.plain)
	if i < 0 {
		return nil
	}
	return []int{i, i + len(s.rule.plain)}
}

// lowerASCII appends src to dst with the letters A-Z in lower case.
func lowerASCII(dst, src []byte) []byte {
	dst = append(dst, src...)
	for i, c := range dst {
		if c >= 'A' && c <= 'Z' {
			dst[i] = c + 'a' - 'A'
		}
	}
	return dst
}
