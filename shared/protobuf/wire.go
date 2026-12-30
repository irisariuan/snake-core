// Package protobuf reads Protocol Buffers without their .proto files: the
// fields of a message by their numbers, and the frames of gRPC, gRPC-Web and
// Connect. It also writes them as a text that a person can edit, and makes the
// same bytes of that again (edit.go).
package protobuf

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"unicode/utf8"
)

const (
	lastMost  = 64 << 10  // unzipped of the trailers
	FieldMax  = 1<<29 - 1 // the largest field number
	deepCheck = 100       // groups in groups, as many as the usual parsers take
)

// Base64 decodes base64 that may end, with its padding, and begin again.
func Base64(b []byte, cut bool) ([]byte, bool) {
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

// Frame is a message of gRPC, gRPC-Web or Connect, or what follows the last.
type Frame struct {
	Data       []byte
	Compressed bool
	Trailer    bool // gRPC-Web: lines of headers
	End        bool // Connect: JSON
	Cut        bool
}

// Frames splits a body; false: it does not consist of frames.
func Frames(b []byte, connect, cut bool) (out []Frame, ok bool) {
	for len(b) > 0 {
		flags := b[0]
		if connect && flags > 3 || !connect && flags&^0x81 != 0 {
			return nil, false
		}
		if len(b) < 5 {
			return out, cut
		}
		f := Frame{Compressed: flags&1 != 0, Trailer: !connect && flags&0x80 != 0, End: connect && flags&2 != 0}
		n := uint64(binary.BigEndian.Uint32(b[1:]))
		b = b[5:]
		if n > uint64(len(b)) {
			if !cut {
				return nil, false
			}
			f.Cut, n = true, uint64(len(b))
		}
		f.Data, b = b[:n], b[n:]
		out = append(out, f)
	}
	return out, true
}

// Unzipper undoes the compression of the messages of one body. A reader takes
// about 40 KB, so one serves them all.
type Unzipper struct {
	Encoding string // of the headers, in lower case
	Left     int64  // that may still come of them
	gzip     *gzip.Reader
	zlib     io.ReadCloser
}

// Unzip returns up to what is left for a message, and of a last one a little in
// any case. short: that is not all of it.
func (u *Unzipper) Unzip(b []byte, last bool) (out []byte, short, ok bool) {
	r, err := u.reader(bytes.NewReader(b))
	if err != nil {
		return nil, false, false
	}
	most := u.Left
	if last {
		most = lastMost
	}
	out, err = io.ReadAll(io.LimitReader(r, most+1))
	if short = int64(len(out)) > most; short {
		out = out[:most]
	}
	u.Left = max(u.Left-int64(len(out)), 0)
	return out, short || err != nil, err == nil || len(out) > 0
}

func (u *Unzipper) reader(b io.Reader) (io.Reader, error) {
	var err error
	switch u.Encoding {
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

// The wire types (Field.Wire).
const (
	Varint  = 0
	Fixed64 = 1
	Len     = 2
	Start   = 3 // of a group
	End     = 4
	Fixed32 = 5
)

type Field struct {
	Number uint64
	Wire   int
	Value  uint64 // a number
	Data   []byte // of Len
	Size   int    // of the whole field; 0: this is none
	Short  bool   // it goes on after the end of what there is
}

// Next reads the field that b begins with.
func Next(b []byte) (f Field) {
	tag, n := binary.Uvarint(b)
	if n <= 0 {
		return Field{Short: n == 0}
	}
	f.Number, f.Wire = tag>>3, int(tag&7)
	if f.Number == 0 || f.Number > FieldMax {
		return Field{}
	}
	rest := b[n:]
	more := 0
	switch f.Wire {
	case Varint:
		if f.Value, more = binary.Uvarint(rest); more <= 0 {
			return Field{Short: more == 0}
		}
	case Fixed64:
		if len(rest) < 8 {
			return Field{Short: true}
		}
		f.Value, more = binary.LittleEndian.Uint64(rest), 8
	case Fixed32:
		if len(rest) < 4 {
			return Field{Short: true}
		}
		f.Value, more = uint64(binary.LittleEndian.Uint32(rest)), 4
	case Len:
		size, m := binary.Uvarint(rest)
		if m <= 0 || size > math.MaxInt32 {
			return Field{Short: m == 0}
		}
		rest = rest[m:]
		if f.Short = size > uint64(len(rest)); f.Short {
			size = uint64(len(rest))
		}
		f.Data, more = rest[:size], m+int(size)
	case Start, End:
	default:
		return Field{}
	}
	f.Size = n + more
	return f
}

// Fits reports whether b is a message, or with cut the start of one. It does
// not look into the fields.
func Fits(b []byte, cut bool) bool {
	var groups []uint64
	for len(b) > 0 {
		f := Next(b)
		if f.Short {
			return cut
		}
		if f.Size == 0 {
			return false
		}
		switch f.Wire {
		case Start:
			if len(groups) == deepCheck {
				return false
			}
			groups = append(groups, f.Number)
		case End:
			n := len(groups) - 1
			if n < 0 || groups[n] != f.Number {
				return false
			}
			groups = groups[:n]
		}
		b = b[f.Size:]
	}
	return cut || len(groups) == 0
}

// IsMessageText tells a text from a message. Few texts are messages by chance, and
// few messages have only bytes that show. But one can begin with a line break:
// that is how a first field that is a text begins.
func IsMessageText(b []byte, cut bool) bool {
	return len(b) == 0 || IsText(b, cut) && !(bytes.ContainsAny(b, "\n\r\t") && Fits(b, false))
}

// IsText reports whether bytes are a text, with cut the start of one.
func IsText(b []byte, cut bool) bool {
	for i := 0; i < len(b); {
		c := b[i]
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return false
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n == 1 {
			return cut && !utf8.FullRune(b[i:])
		}
		i += n
	}
	return len(b) > 0
}
