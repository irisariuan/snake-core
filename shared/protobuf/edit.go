package protobuf

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The text of a body, a field a line:
//
//	1: "a text"
//	2: 150
//	3: {
//	  1: -1
//	}
//	4: hex 0a ff
//	5: double 1.5
//
// A number by itself is a varint, those of a fixed size say which: fixed32,
// fixed64, float or double. Long bytes are base64, and a group (an old kind of
// message) is "3: group {". What the bytes do not say cannot be told: a yes
// is 1, and a text that looks like a message is written as one. Whatever it is
// taken for, the same bytes come of it.
//
// Messages in frames are apart by a line "--- message", and what gRPC-Web and
// Connect put behind the last one follows "--- trailers" and "--- end".

const (
	indentMost = 24
	deepMost   = 60  // messages in messages that are written as such
	hexMost    = 256 // longer bytes are base64
)

const (
	messageLine  = "--- message"
	trailersLine = "--- trailers"
	endLine      = "--- end"
)

// Text writes a whole body as a text. encoding is what its frames are
// compressed with. false: it is no such body, its bytes would not be the same
// again, or the text would be longer than most.
func (f Format) Text(data []byte, encoding string, most int) (string, bool) {
	w := writer{most: most}
	if f == GRPCWebText {
		var ok bool
		if data, ok = Base64(data, false); !ok {
			return "", false
		}
	}
	if f == Message {
		ok := w.message(data) && same(&w, data)
		return w.b.String(), ok
	}
	if !f.Framed() {
		return "", false
	}
	list, ok := Frames(data, f == Connect, false)
	if !ok || len(list) == 0 {
		return "", false
	}
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	u := Unzipper{Encoding: encoding, Left: int64(most)}
	for i, one := range list {
		last := one.Trailer || one.End
		if last && i != len(list)-1 {
			return "", false
		}
		if one.Compressed && len(one.Data) > 0 {
			var short bool
			if one.Data, short, ok = u.Unzip(one.Data, last); short || !ok {
				return "", false
			}
		}
		switch {
		case one.Trailer:
			w.line(trailersLine)
		case one.End:
			w.line(endLine)
		case i > 0 || len(list) > 1 && len(one.Data) == 0:
			w.line(messageLine)
		}
		if last {
			s := string(one.Data)
			if !utf8.ValidString(s) {
				return "", false
			}
			w.b.WriteString(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")))
			continue
		}
		m := writer{most: most - w.b.Len()}
		if !m.message(one.Data) || !same(&m, one.Data) {
			return "", false
		}
		w.b.WriteString(m.b.String())
	}
	return w.b.String(), w.b.Len() <= most
}

// same reports whether the text of a message makes its bytes again.
func same(w *writer, b []byte) bool {
	r := reader{s: w.b.String()}
	out, err := r.fields(nil, 0)
	return err == nil && bytes.Equal(out, b)
}

type writer struct {
	b     strings.Builder
	most  int
	depth int
}

// line begins a line, and puts s there.
func (w *writer) line(s string) {
	if w.b.Len() > 0 && !strings.HasSuffix(w.b.String(), "\n") {
		w.b.WriteByte('\n')
	}
	w.b.WriteString(s)
	w.b.WriteByte('\n')
}

// message writes one; false: it is none, or too long.
func (w *writer) message(b []byte) bool {
	if !Fits(b, false) {
		return false
	}
	for len(b) > 0 {
		if w.b.Len() > w.most || w.depth > deepMost+deepCheck {
			return false
		}
		f := Next(b)
		b = b[f.Size:]
		if f.Wire == End {
			w.depth--
			w.indent()
			w.b.WriteString("}\n")
			continue
		}
		w.indent()
		w.b.WriteString(strconv.FormatUint(f.Number, 10))
		w.b.WriteString(": ")
		switch f.Wire {
		case Varint:
			w.b.WriteString(strconv.FormatInt(int64(f.Value), 10))
		case Fixed64:
			w.fixed(f.Value, math.Float64frombits(f.Value), 64, "double ", "fixed64 ")
		case Fixed32:
			w.fixed(f.Value, float64(math.Float32frombits(uint32(f.Value))), 32, "float ", "fixed32 ")
		case Start:
			w.b.WriteString("group {")
			w.depth++
		case Len:
			switch {
			case IsMessageText(f.Data, false):
				w.text(string(f.Data))
			case w.depth < deepMost && exact(f.Data):
				w.b.WriteString("{\n")
				w.depth++
				if !w.message(f.Data) {
					return false
				}
				w.depth--
				w.indent()
				w.b.WriteByte('}')
			case len(f.Data) > hexMost:
				w.b.WriteString("base64 ")
				w.b.WriteString(base64.StdEncoding.EncodeToString(f.Data))
			default:
				fmt.Fprintf(&w.b, "hex % x", f.Data)
			}
		}
		w.b.WriteByte('\n')
	}
	return w.b.Len() <= w.most
}

func (w *writer) indent() {
	for range min(w.depth, indentMost) {
		w.b.WriteString("  ")
	}
}

// fixed writes a number as a fraction if it is a likely one.
func (w *writer) fixed(v uint64, f float64, bits int, fraction, whole string) {
	if IsFraction(f) {
		w.b.WriteString(fraction)
		w.b.WriteString(strconv.FormatFloat(f, 'g', -1, bits))
		return
	}
	w.b.WriteString(whole)
	w.b.WriteString(strconv.FormatUint(v, 10))
}

// IsFraction reports whether the bytes of a number of a fixed size are likely
// to be a fraction: few whole numbers look like one of a usual size.
func IsFraction(f float64) bool {
	a := math.Abs(f)
	return a >= 1e-9 && a < 1e15
}

func (w *writer) text(s string) {
	w.b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			w.b.WriteByte('\\')
			w.b.WriteRune(r)
		case r == '\n':
			w.b.WriteString(`\n`)
		case r == '\r':
			w.b.WriteString(`\r`)
		case r == '\t':
			w.b.WriteString(`\t`)
		// The last two join emoji and letters.
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) && r != 0x200C && r != 0x200D:
			fmt.Fprintf(&w.b, `\u{%x}`, r)
		default:
			w.b.WriteRune(r)
		}
	}
	w.b.WriteByte('"')
}

// exact reports whether b is a message whose numbers are all as short as they
// can be: longer ones would not come out the same.
func exact(b []byte) bool {
	if !Fits(b, false) {
		return false
	}
	for len(b) > 0 {
		f := Next(b)
		n := size(f.Number<<3 | uint64(f.Wire))
		switch f.Wire {
		case Varint:
			n += size(f.Value)
		case Fixed64:
			n += 8
		case Fixed32:
			n += 4
		case Len:
			n += size(uint64(len(f.Data))) + len(f.Data)
		}
		if n != f.Size {
			return false
		}
		b = b[f.Size:]
	}
	return true
}

func size(v uint64) (n int) {
	for n = 1; v > 0x7f; n++ {
		v >>= 7
	}
	return n
}

// Bytes makes a body of a text as Text writes it. Its frames are not
// compressed, which each says of itself.
func (f Format) Bytes(text string) ([]byte, error) {
	if !f.Framed() {
		r := reader{s: text}
		return r.fields(nil, 0)
	}
	var out []byte
	frame := func(flags byte, b []byte) error {
		if uint64(len(b)) > math.MaxUint32 {
			return errLong
		}
		out = append(out, flags)
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		out = append(out, b...)
		return nil
	}
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	at, first := 1, true // the number of the line
	for more := true; more; first = false {
		one := text
		var next string
		one, next, text, more = section(text)
		r := reader{s: one, before: at - 1}
		b, err := r.fields(nil, 0)
		if err != nil {
			return nil, err
		}
		if !first || !more || len(b) > 0 {
			if err := frame(0, b); err != nil {
				return nil, err
			}
		}
		at += strings.Count(one, "\n") + 1
		switch last := strings.TrimSpace(text); {
		case !more || next == messageLine:
		case next == trailersLine && f != Connect:
			var lines strings.Builder
			for l := range strings.Lines(last) {
				if l = strings.TrimSpace(l); l != "" {
					lines.WriteString(l + "\r\n")
				}
			}
			err, more = frame(0x80, []byte(lines.String())), false
		case next == endLine && f == Connect:
			err, more = frame(2, []byte(last)), false
		default:
			err = lineError(at - 1)
		}
		if err != nil {
			return nil, err
		}
	}
	if f == GRPCWebText {
		out = base64.StdEncoding.AppendEncode(nil, out)
	}
	return out, nil
}

var errLong = errors.New("the body is too long")

// section cuts text at the next line that begins with ---.
func section(text string) (before, line, after string, ok bool) {
	for i := 0; ; {
		end := strings.IndexByte(text[i:], '\n')
		l := text[i:]
		if end >= 0 {
			l = text[i : i+end]
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "---") {
			if t == "---" {
				t = messageLine
			}
			return text[:i], t, strings.TrimPrefix(text[i+len(l):], "\n"), true
		}
		if end < 0 {
			return text, "", "", false
		}
		i += end + 1
	}
}

func lineError(n int) error {
	return fmt.Errorf(`line %d of the Protobuf body cannot be read: write a field as 1: 5, 1: "text" or 1: { }`, n)
}

type reader struct {
	s      string
	i      int
	before int // lines before s
}

func (r *reader) bad(at int) error {
	s := strings.ReplaceAll(r.s[:min(at, len(r.s))], "\r\n", "\n")
	return lineError(r.before + 1 + strings.Count(s, "\n") + strings.Count(s, "\r"))
}

// space skips what stands between two words.
func (r *reader) space() {
	for r.i < len(r.s) {
		c, n := utf8.DecodeRuneInString(r.s[r.i:])
		switch {
		case unicode.IsSpace(c):
			r.i += n
		case strings.HasPrefix(r.s[r.i:], "//"):
			if end := strings.IndexAny(r.s[r.i:], "\r\n"); end >= 0 {
				r.i += end
			} else {
				r.i = len(r.s)
			}
		default:
			return
		}
	}
}

func (r *reader) eat(c byte) bool {
	r.space()
	if r.i < len(r.s) && r.s[r.i] == c {
		r.i++
		return true
	}
	return false
}

// word reads letters, digits and what else numbers have.
func (r *reader) word() string {
	r.space()
	from := r.i
	for r.i < len(r.s) {
		c := r.s[r.i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '+' || c == '.') {
			break
		}
		r.i++
	}
	return r.s[from:r.i]
}

// fields reads those of a message, up to the end of the text or, in a message
// in it, to its }.
func (r *reader) fields(out []byte, depth int) ([]byte, error) {
	open := r.i
	if depth > deepMost+deepCheck {
		return nil, r.bad(open)
	}
	for {
		r.space()
		if r.i == len(r.s) {
			if depth > 0 {
				return nil, r.bad(open)
			}
			return out, nil
		}
		at := r.i
		if depth > 0 && r.eat('}') {
			return out, nil
		}
		number, err := strconv.ParseUint(r.word(), 10, 32)
		if err != nil || number == 0 || number > FieldMax || !r.eat(':') {
			return nil, r.bad(at)
		}
		if out, err = r.value(out, number<<3, depth); err != nil {
			return nil, err
		}
	}
}

func (r *reader) value(out []byte, tag uint64, depth int) ([]byte, error) {
	r.space()
	at := r.i
	bytesOf := func(b []byte) []byte {
		out = binary.AppendUvarint(out, tag|Len)
		out = binary.AppendUvarint(out, uint64(len(b)))
		return append(out, b...)
	}
	if r.eat('{') {
		b, err := r.fields(nil, depth+1)
		if err != nil {
			return nil, err
		}
		return bytesOf(b), nil
	}
	if s, is, ok := r.text(); is {
		if !ok {
			return nil, r.bad(at)
		}
		return bytesOf([]byte(s)), nil
	}
	switch w := r.word(); w {
	case "":
	case "group":
		if r.eat('{') {
			out, err := r.fields(binary.AppendUvarint(out, tag|Start), depth+1)
			if err != nil {
				return nil, err
			}
			return binary.AppendUvarint(out, tag|End), nil
		}
	case "hex", "base64":
		// The rest of the line: it can be nothing.
		end := strings.IndexAny(r.s[r.i:], "\r\n}")
		if end < 0 {
			end = len(r.s) - r.i
		}
		s := r.s[r.i : r.i+end]
		r.i += end
		if w == "hex" {
			s, _, _ = strings.Cut(s, "//") // which base64 may have
		}
		s = strings.Join(strings.Fields(s), "")
		b, err := hex.DecodeString(s)
		if w == "base64" {
			b, err = base64.StdEncoding.DecodeString(s)
		}
		if err == nil {
			return bytesOf(b), nil
		}
	case "fixed32", "fixed64":
		bits := 64
		if w == "fixed32" {
			bits = 32
		}
		if v, ok := whole(r.word(), bits); ok {
			if bits == 32 {
				return binary.LittleEndian.AppendUint32(binary.AppendUvarint(out, tag|Fixed32), uint32(v)), nil
			}
			return binary.LittleEndian.AppendUint64(binary.AppendUvarint(out, tag|Fixed64), v), nil
		}
	case "float":
		if v, err := strconv.ParseFloat(r.word(), 32); err == nil {
			return binary.LittleEndian.AppendUint32(binary.AppendUvarint(out, tag|Fixed32), math.Float32bits(float32(v))), nil
		}
	case "double":
		if v, err := strconv.ParseFloat(r.word(), 64); err == nil {
			return binary.LittleEndian.AppendUint64(binary.AppendUvarint(out, tag|Fixed64), math.Float64bits(v)), nil
		}
	case "true", "false":
		v := uint64(0)
		if w == "true" {
			v = 1
		}
		return binary.AppendUvarint(binary.AppendUvarint(out, tag|Varint), v), nil
	default:
		if v, ok := whole(w, 64); ok {
			return binary.AppendUvarint(binary.AppendUvarint(out, tag|Varint), v), nil
		}
	}
	return nil, r.bad(at)
}

// whole reads a number, one below zero as its two's complement.
func whole(s string, bits int) (uint64, bool) {
	if strings.HasPrefix(s, "-") {
		v, err := strconv.ParseInt(s, 10, bits)
		return uint64(v), err == nil
	}
	v, err := strconv.ParseUint(s, 10, bits)
	return v, err == nil
}

// text reads one in quotation marks. is: there is one; ok: it ends, on its
// line. Keyboards may put curly marks in place of the straight ones: one that
// begins with those also ends with them.
func (r *reader) text() (s string, is, ok bool) {
	rest := r.s[r.i:]
	var ends string
	for _, open := range []string{`"`, "“", "”"} {
		if strings.HasPrefix(rest, open) {
			r.i += len(open)
			if ends = `"`; open != `"` {
				ends = `"“”`
			}
			break
		}
	}
	if ends == "" {
		return "", false, false
	}
	var b strings.Builder
	for r.i < len(r.s) {
		c, n := utf8.DecodeRuneInString(r.s[r.i:])
		r.i += n
		switch {
		case strings.ContainsRune(ends, c):
			return b.String(), true, true
		case c == '\n' || c == '\r':
			return "", true, false
		case c != '\\':
			b.WriteString(r.s[r.i-n : r.i])
			continue
		case r.i == len(r.s):
			return "", true, false
		}
		e := r.s[r.i]
		switch r.i++; e {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '"', '\\':
			b.WriteByte(e)
		case 'u':
			end := strings.IndexByte(r.s[r.i:], '}')
			if end < 0 || r.s[r.i] != '{' {
				return "", true, false
			}
			v, err := strconv.ParseUint(r.s[r.i+1:r.i+end], 16, 32)
			if err != nil || v > unicode.MaxRune || !utf8.ValidRune(rune(v)) {
				return "", true, false
			}
			b.WriteRune(rune(v))
			r.i += end + 1
		default:
			return "", true, false
		}
	}
	return "", true, false
}
