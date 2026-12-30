package content

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// In Protobuf a Field goes by numbers, as the names are only in the app's own
// code: 1.2 is every field 2 in every field 1, 1[0].2 only that of the first
// field 1, and * is any field.

type protoStep struct {
	number uint64 // 0: any
	index  int    // of those with the number; -1: all
}

// protoPath is f for Protobuf; nil: it is for JSON only.
func (f Field) protoPath() []protoStep {
	var out []protoStep
	for i := 0; i < len(f); i++ {
		s := protoStep{index: -1}
		switch {
		case f[i].bracket || !f[i].any && (f[i].index < 1 || f[i].index > protobuf.FieldMax):
			return nil
		case !f[i].any:
			s.number = uint64(f[i].index)
		}
		if i+1 < len(f) && f[i+1].bracket {
			i++
			if !f[i].any {
				s.index = f[i].index
			}
		}
		out = append(out, s)
	}
	return out
}

// EditProtobuf is EditJSON for a message of Protobuf. A number keeps its kind
// (whole, or a fraction of a fixed size), and what is a text or bytes gets a
// text; a number does not replace bytes that are no text. n is 0 also when b is
// no message.
func (r *Rule) EditProtobuf(b []byte) (out []byte, n int) {
	path := r.Field.protoPath()
	if len(path) == 0 || !protobuf.Fits(b, false) {
		return b, 0
	}
	e := protoEdit{r: r}
	if !r.Remove {
		d := json.NewDecoder(strings.NewReader(r.Replace))
		d.UseNumber()
		if d.Decode(&e.value) != nil {
			return b, 0
		}
		switch e.value.(type) {
		case string, json.Number, bool:
		default:
			return b, 0 // an object or a list says nothing of its fields' kinds
		}
	}
	out = e.message(b, path)
	if e.n == 0 || e.over() {
		return b, 0
	}
	if r.Spare != nil && r.Spare.Add(-int64(e.more)) < 0 {
		r.Spare.Store(-1)
		return b, 0
	}
	return out, e.n
}

type protoEdit struct {
	r     *Rule
	value any // string, json.Number or bool
	n     int
	more  int
}

func (e *protoEdit) over() bool { return e.n > maxPlaces || e.more > maxMore }

// message edits b, which fits.
func (e *protoEdit) message(b []byte, path []protoStep) []byte {
	step, last := path[0], len(path) == 1
	var out []byte
	at, from := 0, 0 // of b; what is before from is in out
	seen, wire := 0, -1
	for at < len(b) && !e.over() {
		f := protobuf.Next(b[at:])
		begin, end := at, at+f.Size
		inner := end
		if f.Wire == protobuf.Start {
			inner, end = groupEnd(b, end)
		}
		at = end
		if step.number != 0 && step.number != f.Number {
			continue
		}
		wire = f.Wire
		seen++
		if step.index >= 0 && step.index != seen-1 || last && e.r.Action == Append {
			continue
		}
		was := e.n
		var with []byte
		switch {
		case last && e.r.Remove:
			e.n++
		case last:
			with = e.field(f)
		case f.Wire == protobuf.Start:
			with = append(with, b[begin:begin+f.Size]...)
			with = append(with, e.message(b[begin+f.Size:inner], path[1:])...)
			with = append(with, b[inner:end]...)
		case f.Wire == protobuf.Len && protobuf.Fits(f.Data, false):
			with = bytesField(f.Number, e.message(f.Data, path[1:]))
		}
		if e.n == was {
			continue
		}
		out = append(append(out, b[from:begin]...), with...)
		from = end
	}
	if last && e.r.Action == Append && step.number != 0 && step.index < 0 {
		if with := e.field(protobuf.Field{Number: step.number, Wire: wire}); with != nil {
			return append(append(out, b...), with...)
		}
	}
	if from == 0 && out == nil {
		return b
	}
	return append(out, b[from:]...)
}

// groupEnd is where the group that begins before from ends, without and with
// its last tag.
func groupEnd(b []byte, from int) (inner, end int) {
	for depth := 1; ; {
		f := protobuf.Next(b[from:])
		switch f.Wire {
		case protobuf.Start:
			depth++
		case protobuf.End:
			if depth--; depth == 0 {
				return from, from + f.Size
			}
		}
		from += f.Size
	}
}

func bytesField(number uint64, b []byte) []byte {
	out := binary.AppendUvarint(nil, number<<3|protobuf.Len)
	return append(binary.AppendUvarint(out, uint64(len(b))), b...)
}

// field is the value as a field like was (Wire -1: there is none yet); nil: it
// cannot be one of that kind.
func (e *protoEdit) field(was protobuf.Field) []byte {
	out := e.make(was)
	if out != nil {
		e.n++
		e.more += len(out)
	}
	return out
}

func (e *protoEdit) make(was protobuf.Field) []byte {
	text, isText := e.value.(string)
	switch v := e.value.(type) {
	case json.Number:
		text = v.String()
	case bool:
		text = strconv.FormatBool(v)
	}
	if was.Wire == -1 {
		_, isYes := e.value.(bool)
		switch {
		case isText:
			was.Wire = protobuf.Len
		case isYes || !strings.ContainsAny(text, ".eE"):
			was.Wire = protobuf.Varint
		default:
			was.Wire = protobuf.Fixed64
		}
	}
	if was.Wire == protobuf.Len {
		if !isText && !protobuf.IsText(was.Data, false) {
			return nil // a message, or a list of numbers
		}
		return bytesField(was.Number, []byte(text))
	}
	switch text {
	case "true":
		text = "1"
	case "false":
		text = "0"
	}
	whole, isWhole := uint64(0), false
	if v, err := strconv.ParseUint(text, 10, 64); err == nil {
		whole, isWhole = v, true
	} else if v, err := strconv.ParseInt(text, 10, 64); err == nil {
		whole, isWhole = uint64(v), true
	}
	out := binary.AppendUvarint(nil, was.Number<<3|uint64(was.Wire))
	switch was.Wire {
	case protobuf.Varint:
		if isWhole {
			return binary.AppendUvarint(out, whole)
		}
	case protobuf.Fixed64:
		if isWhole && !protobuf.IsFraction(math.Float64frombits(was.Value)) {
			return binary.LittleEndian.AppendUint64(out, whole)
		}
		if v, err := strconv.ParseFloat(text, 64); err == nil {
			return binary.LittleEndian.AppendUint64(out, math.Float64bits(v))
		}
	case protobuf.Fixed32:
		if isWhole && !protobuf.IsFraction(float64(math.Float32frombits(uint32(was.Value)))) {
			if v := int64(whole); whole > math.MaxUint32 && (v >= 0 || v < math.MinInt32) {
				return nil
			}
			return binary.LittleEndian.AppendUint32(out, uint32(whole))
		}
		if v, err := strconv.ParseFloat(text, 32); err == nil {
			return binary.LittleEndian.AppendUint32(out, math.Float32bits(float32(v)))
		}
	}
	return nil
}

// messages is documents for Protobuf: it holds a message until it is whole. In
// frames that is one after the other, so a stream goes on. A changed one is not
// compressed any more, which its frame says.
type messages struct {
	documents
	format protobuf.Format
	unzip  protobuf.Unzipper // of the frames
	coded  []byte            // base64 whose bytes are not known yet
}

func (m *messages) write(p []byte, eof bool) error {
	if m.done {
		return m.pass(p)
	}
	if m.format == protobuf.GRPCWebText {
		m.coded = append(m.coded, p...)
		whole := m.coded[:len(m.coded)/4*4]
		b, ok := protobuf.Base64(whole, false)
		if !ok {
			b, rest := m.buf, m.coded
			m.buf, m.coded = nil, nil
			m.done = true
			m.free()
			if err := m.give(b); err != nil {
				return err
			}
			return m.pass(rest)
		}
		p, m.coded = b, append([]byte(nil), m.coded[len(whole):]...)
	}
	m.buf = append(m.buf, p...)
	at := 0 // before that it has gone on
	for m.format.Framed() && len(m.buf)-at >= 5 {
		list, ok := protobuf.Frames(m.buf[at:at+5], m.format == protobuf.Connect, true)
		size := int64(binary.BigEndian.Uint32(m.buf[at+1:]))
		if !ok || size > ScanLimit {
			m.buf = m.buf[at:]
			return m.end()
		}
		end := at + 5 + int(size)
		if end > len(m.buf) {
			break
		}
		one := m.buf[at:end]
		at = end
		if f := list[0]; !f.Trailer && !f.End {
			one = m.frame(one, f.Compressed)
		}
		if err := m.give(one); err != nil {
			return err
		}
	}
	if at > 0 {
		m.buf = append([]byte(nil), m.buf[at:]...)
	}
	switch {
	case eof && *m.cut:
		m.free()
		return nil
	case eof && !m.format.Framed():
		m.done = true
		b := m.edit(m.buf)
		m.buf = nil
		m.reserve(len(b)) // until it is read
		err := m.give(b)
		if !m.last {
			m.reserve(0)
		}
		return err
	case eof, len(m.buf) > ScanLimit+5:
		return m.end()
	case !m.reserve(cap(m.buf)):
		if m.r.Direction == Upload {
			m.done = true
			m.free()
			return errNoRoom
		}
		return m.end()
	}
	return nil
}

// end passes on what is held, and everything from now on.
func (m *messages) end() error {
	b, rest := m.buf, m.coded
	m.coded, m.done = nil, true
	m.free()
	if err := m.give(b); err != nil {
		return err
	}
	return m.pass(rest)
}

// give passes on bytes as the body has them.
func (m *messages) give(b []byte) error {
	if m.format == protobuf.GRPCWebText {
		// It may end, with its padding, and begin again.
		b = base64.StdEncoding.AppendEncode(nil, b)
	}
	return m.pass(b)
}

func (m *messages) edit(b []byte) []byte {
	if len(b) == 0 {
		return b // an empty body stays empty
	}
	b, n := m.r.EditProtobuf(b)
	for range n {
		m.hit(m.r)
	}
	return b
}

// frame edits one with its five bytes before it.
func (m *messages) frame(b []byte, compressed bool) []byte {
	was := b[5:]
	if compressed && len(was) > 0 {
		m.unzip.Left = ScanLimit
		var short, ok bool
		if was, short, ok = m.unzip.Unzip(was, false); short || !ok {
			return b
		}
	}
	now, n := m.r.EditProtobuf(was)
	if n == 0 {
		return b
	}
	for range n {
		m.hit(m.r)
	}
	out := make([]byte, 5, 5+len(now))
	binary.BigEndian.PutUint32(out[1:], uint32(len(now)))
	return append(out, now...)
}

// EditBinary is EditMessage for a message that is no text: rules with a Field
// change it if it is Protobuf.
func EditBinary(rules []*Rule, b []byte, hit func(*Rule)) []byte {
	for _, r := range rules {
		if r.Field == nil {
			continue
		}
		var n int
		b, n = r.EditProtobuf(b)
		for range n {
			hit(r)
		}
	}
	return b
}

// forProtobuf are those of the rules that can change Protobuf.
func forProtobuf(rules []*Rule) (out []*Rule) {
	for _, r := range rules {
		if r.Field != nil && len(r.Field.protoPath()) > 0 {
			out = append(out, r)
		}
	}
	return out
}
