package parsed

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

const (
	bytesMax  = 64        // shown of a field that is neither text nor message
	unzipMost = 256 << 10 // of all compressed messages of a body
	framesMax = 1000      // messages laid out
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
	runs, format, encoded := layOut(headers, data, cut)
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
	runs, _, _ := layOut(headers, data, cut)
	if runs == nil && len(data) > 0 {
		return dump(data)
	}
	var s strings.Builder
	for _, r := range runs {
		s.WriteString(r.Text)
	}
	return s.String()
}

// layOut lays data out; nil: it is not what the headers say. encoded: it came
// as base64, so what came is a text.
func layOut(headers []string, data []byte, cut bool) (_ []Run, format string, encoded bool) {
	kind := protobuf.FormatOf(value(headers, "content-type"))
	in := data
	if encoded = kind == protobuf.GRPCWebText; encoded {
		var ok bool
		if in, ok = protobuf.Base64(data, cut); !ok {
			return []Run{{Text: clean(string(data))}}, "", true
		}
	}
	var p pieces
	format = "Protobuf"
	switch {
	case kind.Framed():
		list, ok := protobuf.Frames(in, kind == protobuf.Connect, cut)
		if !ok {
			return nil, "", encoded
		}
		if format = "Protobuf (gRPC)"; kind == protobuf.Connect {
			format = "Protobuf (Connect)"
		}
		p.frames(list, strings.ToLower(value(headers, kind.EncodingHeader())))
	case protobuf.Fits(in, cut):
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

func (p *pieces) frames(list []protobuf.Frame, encoding string) {
	u := protobuf.Unzipper{Encoding: encoding, Left: unzipMost}
	zipped := encoding != "" && encoding != "identity"
	several := len(list) > 1 && !list[1].Trailer && !list[1].End
	skipped := false
	for i, f := range list {
		if p.full() {
			return
		}
		last := f.Trailer || f.End
		if i >= framesMax && !last || f.Compressed && zipped && !last && u.Left == 0 {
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
		if f.Compressed && zipped && len(f.Data) > 0 {
			data, short, ok := u.Unzip(f.Data, last)
			if !ok {
				p.add("comment", "// "+clean(encoding))
				p.add("", "\n")
				p.bytes(f.Data)
				continue
			}
			more = short && !f.Cut // what was cut is known to be
			f.Data, f.Cut = data, f.Cut || short
		}
		switch {
		case f.Trailer:
			for l := range strings.Lines(string(f.Data)) {
				if p.full() {
					break
				}
				name, v, _ := strings.Cut(strings.TrimRight(l, "\r\n"), ":")
				p.add("key", clean(name))
				p.add("", ": "+clean(strings.TrimSpace(v))+"\n")
			}
		case f.End:
			p.json(clean(string(f.Data)))
		case len(f.Data) == 0 && f.Cut:
			p.add("comment", "…")
			more = false
		case len(f.Data) == 0:
			p.add("comment", "// 0 bytes")
		case protobuf.Fits(f.Data, f.Cut):
			p.message(f.Data, 0, f.Cut)
		default:
			p.bytes(f.Data)
		}
		if more && !p.full() {
			p.add("comment", "\n…")
		}
	}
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
		f := protobuf.Next(b)
		if f.Size == 0 {
			return // the rest was cut
		}
		b = b[f.Size:]
		if f.Wire == protobuf.End {
			depth--
			line(0)
			p.add("", "}")
			continue
		}
		if !first {
			line(0)
		}
		first = false
		p.add("key", strconv.FormatUint(f.Number, 10))
		p.add("", ": ")
		switch f.Wire {
		case protobuf.Varint:
			p.add("number", strconv.FormatUint(f.Value, 10))
			if v := int64(f.Value); v < 0 {
				p.add("comment", " // "+strconv.FormatInt(v, 10))
			}
		case protobuf.Fixed64:
			p.fixed(f.Value, math.Float64frombits(f.Value), 64)
		case protobuf.Fixed32:
			p.fixed(f.Value, float64(math.Float32frombits(uint32(f.Value))), 32)
		case protobuf.Start:
			p.add("", "{")
			depth++
		case protobuf.Len:
			switch short := cut && f.Short; {
			case protobuf.IsMessageText(f.Data, short):
				p.add("string", `"`+quote(f.Data)+`"`)
			case depth < deepest && protobuf.Fits(f.Data, short):
				p.add("", "{")
				line(1)
				p.message(f.Data, depth+1, short)
				line(0)
				p.add("", "}")
			default:
				p.bytes(f.Data)
			}
		}
	}
}

var quotes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

func quote(b []byte) string { return clean(quotes.Replace(strings.ToValidUTF8(string(b), ""))) }

// fixed shows a number of a fixed size: as a fraction if it is a likely one,
// which few whole numbers are.
func (p *pieces) fixed(v uint64, f float64, bits int) {
	if protobuf.IsFraction(f) {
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
