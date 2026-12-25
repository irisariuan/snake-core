package parsed

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
)

const (
	bytesMax  = 64        // shown of a field that is neither text nor message
	unzipMost = 256 << 10 // of all compressed messages of a body
	lastMost  = 64 << 10  // of the trailers after them
	framesMax = 1000      // messages laid out
	fieldMax  = 1<<29 - 1 // the largest field number
	deepCheck = 100       // groups in groups, as many as the usual parsers take
)

// Protobuf lays out a body that is Protobuf (content.Protobuf), which came with
// these headers; nil: it is empty. The names of the fields are only in the
// app's own code, so a field shows with its number, and what it holds is told
// by its bytes as far as they say it: a text and a message look alike in them,
// as do a number and a yes or no.
func Protobuf(headers []string, data []byte, cut bool) *Body {
	if len(data) == 0 {
		return nil
	}
	b := numbers(data, cut)
	runs, format, encoded := protobuf(headers, data, cut)
	if encoded {
		b.Raw = rawBlocks(clean(string(data)))
	}
	if runs != nil {
		b.Format, b.Blocks = format, blocks(runs)
	}
	return b
}

// ProtobufText is Protobuf for a page that shows texts only.
func ProtobufText(headers []string, data []byte, cut bool) string {
	runs, _, _ := protobuf(headers, data, cut)
	if runs == nil && len(data) > 0 {
		return dump(data)
	}
	var s strings.Builder
	for _, r := range runs {
		s.WriteString(r.Text)
	}
	return s.String()
}

// protobuf lays data out; nil: it is not what the headers say. encoded: it came
// as base64, so what came is a text.
func protobuf(headers []string, data []byte, cut bool) (_ []Run, format string, encoded bool) {
	mt, _ := contentType(headers)
	// These have messages in frames, the others are one message.
	grpc, connect := strings.HasPrefix(mt, "application/grpc"), mt == "application/connect+proto"
	in := data
	if encoded = strings.HasPrefix(mt, "application/grpc-web-text"); encoded {
		var ok bool
		if in, ok = base64Pieces(data, cut); !ok {
			return []Run{{Text: clean(string(data))}}, "", true
		}
	}
	var p pieces
	format = "Protobuf"
	switch {
	case grpc || connect:
		list, ok := frames(in, connect, cut)
		if !ok {
			return nil, "", encoded
		}
		format = "Protobuf (gRPC)"
		encoding := "grpc-encoding"
		if connect {
			format, encoding = "Protobuf (Connect)", "connect-content-encoding"
		}
		p.frames(list, strings.ToLower(value(headers, encoding)))
	case fits(in, cut):
		p.message(in, 0, cut)
	default:
		return nil, "", encoded
	}
	return p.done(), format, encoded
}

func value(headers []string, name string) string {
	for _, l := range headers {
		if n, v, _ := strings.Cut(l, ":"); strings.EqualFold(n, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// base64Pieces decodes base64 that may end, with its padding, and begin again.
func base64Pieces(b []byte, cut bool) ([]byte, bool) {
	b = bytes.Join(bytes.Fields(b), nil)
	if len(b)%4 != 0 && !cut {
		return nil, false
	}
	out := make([]byte, 0, len(b)/4*3)
	var three [3]byte
	for ; len(b) >= 4; b = b[4:] {
		n, err := base64.StdEncoding.Decode(three[:], b[:4])
		if err != nil {
			return nil, false
		}
		out = append(out, three[:n]...)
	}
	return out, true
}

// frame is a message of gRPC, gRPC-Web or Connect, or what follows the last.
type frame struct {
	data       []byte
	compressed bool
	trailer    bool // gRPC-Web: lines of headers
	end        bool // Connect: JSON
	cut        bool
}

// frames splits a body; false: it does not consist of frames.
func frames(b []byte, connect, cut bool) (out []frame, ok bool) {
	for len(b) > 0 {
		flags := b[0]
		if connect && flags > 3 || !connect && flags&^0x81 != 0 {
			return nil, false
		}
		if len(b) < 5 {
			return out, cut
		}
		f := frame{compressed: flags&1 != 0, trailer: !connect && flags&0x80 != 0, end: connect && flags&2 != 0}
		n := uint64(binary.BigEndian.Uint32(b[1:]))
		b = b[5:]
		if n > uint64(len(b)) {
			if !cut {
				return nil, false
			}
			f.cut, n = true, uint64(len(b))
		}
		f.data, b = b[:n], b[n:]
		out = append(out, f)
	}
	return out, true
}

func (p *pieces) frames(list []frame, encoding string) {
	u := unzipper{encoding: encoding, left: unzipMost}
	zipped := encoding != "" && encoding != "identity"
	several := len(list) > 1 && !list[1].trailer && !list[1].end
	skipped := false
	for i, f := range list {
		if p.full() {
			return
		}
		last := f.trailer || f.end
		if i >= framesMax && !last || f.compressed && zipped && !last && u.left == 0 {
			if !skipped {
				p.add("comment", "\n\n…")
			}
			skipped = true
			continue
		}
		if i > 0 {
			p.add("", "\n\n")
		}
		if several && !last {
			p.add("comment", "// #"+strconv.Itoa(i+1))
			p.add("", "\n")
		}
		more := false
		if f.compressed && zipped && len(f.data) > 0 {
			data, short, ok := u.unzip(f.data, last)
			if !ok {
				p.add("comment", "// "+clean(encoding))
				p.add("", "\n")
				p.bytes(f.data)
				continue
			}
			more = short && !f.cut // what was cut is known to be
			f.data, f.cut = data, f.cut || short
		}
		switch {
		case f.trailer:
			for l := range strings.Lines(string(f.data)) {
				if p.full() {
					break
				}
				name, v, _ := strings.Cut(strings.TrimRight(l, "\r\n"), ":")
				p.add("key", clean(name))
				p.add("", ": "+clean(strings.TrimSpace(v))+"\n")
			}
		case f.end:
			p.json(clean(string(f.data)))
		case len(f.data) == 0 && f.cut:
			p.add("comment", "…")
			more = false
		case len(f.data) == 0:
			p.add("comment", "// 0 bytes")
		case fits(f.data, f.cut):
			p.message(f.data, 0, f.cut)
		default:
			p.bytes(f.data)
		}
		if more && !p.full() {
			p.add("comment", "\n…")
		}
	}
}

// unzipper undoes the compression of the messages of one body. A reader takes
// about 40 KB, so one serves them all.
type unzipper struct {
	encoding string
	left     int64
	gzip     *gzip.Reader
	zlib     io.ReadCloser
}

// unzip returns up to what is left for a message, and of a last one a little in
// any case. short: that is not all of it.
func (u *unzipper) unzip(b []byte, last bool) (out []byte, short, ok bool) {
	r, err := u.reader(bytes.NewReader(b))
	if err != nil {
		return nil, false, false
	}
	most := u.left
	if last {
		most = lastMost
	}
	out, err = io.ReadAll(io.LimitReader(r, most+1))
	if short = int64(len(out)) > most; short {
		out = out[:most]
	}
	u.left = max(u.left-int64(len(out)), 0)
	return out, short || err != nil, err == nil || len(out) > 0
}

func (u *unzipper) reader(b io.Reader) (io.Reader, error) {
	var err error
	switch u.encoding {
	case "gzip":
		if u.gzip == nil {
			u.gzip = new(gzip.Reader)
		}
		return u.gzip, u.gzip.Reset(b)
	case "deflate":
		if u.zlib != nil {
			return u.zlib, u.zlib.(zlib.Resetter).Reset(b, nil)
		}
		// A nil one of its type if that fails.
		var z io.ReadCloser
		if z, err = zlib.NewReader(b); err == nil {
			u.zlib = z
		}
		return z, err
	}
	return nil, errEncoding
}

var errEncoding = errors.New("unknown encoding")

// The wire types.
const (
	wireVarint = 0
	wire64     = 1
	wireLen    = 2
	wireStart  = 3 // of a group
	wireEnd    = 4
	wire32     = 5
)

type field struct {
	number uint64
	wire   int
	value  uint64 // a number
	data   []byte // of wireLen
	size   int    // of the whole field; 0: this is none
	short  bool   // it goes on after the end of what there is
}

// next reads the field that b begins with.
func next(b []byte) (f field) {
	tag, n := binary.Uvarint(b)
	if n <= 0 {
		return field{short: n == 0}
	}
	f.number, f.wire = tag>>3, int(tag&7)
	if f.number == 0 || f.number > fieldMax {
		return field{}
	}
	rest := b[n:]
	more := 0
	switch f.wire {
	case wireVarint:
		if f.value, more = binary.Uvarint(rest); more <= 0 {
			return field{short: more == 0}
		}
	case wire64:
		if len(rest) < 8 {
			return field{short: true}
		}
		f.value, more = binary.LittleEndian.Uint64(rest), 8
	case wire32:
		if len(rest) < 4 {
			return field{short: true}
		}
		f.value, more = uint64(binary.LittleEndian.Uint32(rest)), 4
	case wireLen:
		size, m := binary.Uvarint(rest)
		if m <= 0 || size > math.MaxInt32 {
			return field{short: m == 0}
		}
		rest = rest[m:]
		if f.short = size > uint64(len(rest)); f.short {
			size = uint64(len(rest))
		}
		f.data, more = rest[:size], m+int(size)
	case wireStart, wireEnd:
	default:
		return field{}
	}
	f.size = n + more
	return f
}

// fits reports whether b is a message, or with cut the start of one. It does
// not look into the fields.
func fits(b []byte, cut bool) bool {
	var groups []uint64
	for len(b) > 0 {
		f := next(b)
		if f.short {
			return cut
		}
		if f.size == 0 {
			return false
		}
		switch f.wire {
		case wireStart:
			if len(groups) == deepCheck {
				return false
			}
			groups = append(groups, f.number)
		case wireEnd:
			n := len(groups) - 1
			if n < 0 || groups[n] != f.number {
				return false
			}
			groups = groups[:n]
		}
		b = b[f.size:]
	}
	return cut || len(groups) == 0
}

// full ends what gets too long.
func (p *pieces) full() bool {
	if p.size < linesMax {
		return false
	}
	if !p.ended {
		p.ended = true
		p.add("comment", "\n…")
	}
	return true
}

// message lays out one that fits, a field a line.
func (p *pieces) message(b []byte, depth int, cut bool) {
	line := func(more int) {
		p.add("", "\n"+strings.Repeat("  ", min(depth+more, deepest)))
	}
	first := true
	for len(b) > 0 && !p.full() {
		f := next(b)
		if f.size == 0 {
			return // the rest was cut
		}
		b = b[f.size:]
		if f.wire == wireEnd {
			depth--
			line(0)
			p.add("", "}")
			continue
		}
		if !first {
			line(0)
		}
		first = false
		p.add("key", strconv.FormatUint(f.number, 10))
		p.add("", ": ")
		switch f.wire {
		case wireVarint:
			p.add("number", strconv.FormatUint(f.value, 10))
			if v := int64(f.value); v < 0 {
				p.add("comment", " // "+strconv.FormatInt(v, 10))
			}
		case wire64:
			p.fixed(f.value, math.Float64frombits(f.value), 64)
		case wire32:
			p.fixed(f.value, float64(math.Float32frombits(uint32(f.value))), 32)
		case wireStart:
			p.add("", "{")
			depth++
		case wireLen:
			switch short := cut && f.short; {
			case isText(f.data, short):
				p.add("string", `"`+quote(f.data)+`"`)
			case depth < deepest && fits(f.data, short):
				p.add("", "{")
				line(1)
				p.message(f.data, depth+1, short)
				line(0)
				p.add("", "}")
			default:
				p.bytes(f.data)
			}
		}
	}
}

// isText tells a text from a message. Few texts are messages by chance, and
// few messages have only bytes that show. But one can begin with a line break:
// that is how a first field that is a text begins.
func isText(b []byte, cut bool) bool {
	return len(b) == 0 || content.IsText(b, cut) && !(bytes.ContainsAny(b, "\n\r\t") && fits(b, false))
}

var quotes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

func quote(b []byte) string { return clean(quotes.Replace(strings.ToValidUTF8(string(b), ""))) }

// fixed shows a number of a fixed size: as a fraction if it is a likely one,
// which few whole numbers are.
func (p *pieces) fixed(v uint64, f float64, bits int) {
	if a := math.Abs(f); a >= 1e-9 && a < 1e15 {
		p.add("number", strconv.FormatFloat(f, 'g', -1, bits))
		p.add("comment", fmt.Sprintf(" // 0x%0*x", bits/4, v))
		return
	}
	p.add("number", strconv.FormatUint(v, 10))
	if s := int64(v<<(64-bits)) >> (64 - bits); s < 0 {
		p.add("comment", " // "+strconv.FormatInt(s, 10))
	}
}

func (p *pieces) bytes(b []byte) {
	s := strings.TrimSuffix(fmt.Sprintf("% x", b[:min(len(b), bytesMax)]), " ")
	if len(b) > bytesMax {
		s += " …"
	}
	p.add("", s)
	p.add("comment", fmt.Sprintf(" // %d bytes", len(b)))
}
