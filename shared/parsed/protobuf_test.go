package parsed

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/inspect"
)

func num(n int, v uint64) string {
	return string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(n)<<3), v))
}

func length(n int, s string) string {
	return string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(n)<<3|2), uint64(len(s)))) + s
}

func fixed64(n int, v uint64) string {
	return string(binary.LittleEndian.AppendUint64(binary.AppendUvarint(nil, uint64(n)<<3|1), v))
}

func framed(flags byte, s string) string {
	return string(binary.BigEndian.AppendUint32([]byte{flags}, uint32(len(s)))) + s
}

func zipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func deflated(s string) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

func answer(mt, data string, cut bool, more ...string) *Body {
	return Of(inspect.Event{RespHeaders: append(more, "content-type: "+mt), RespData: []byte(data), RespCut: cut}).RespBody
}

func TestProtobuf(t *testing.T) {
	const minus = math.MaxUint64
	for name, c := range map[string]struct {
		in, want string
		cut      bool
	}{
		"numbers": {in: num(1, 150) + num(2, minus) + fixed64(3, math.Float64bits(1.5)) + fixed64(4, 7) + fixed64(5, minus) + "\x35\x00\x00\x20\x40" + "\x3d\xff\xff\xff\xff",
			want: "1: 150\n2: 18446744073709551615 // -1\n3: 1.5 // 0x3ff8000000000000\n4: 7\n5: 18446744073709551615 // -1\n6: 2.5 // 0x40200000\n7: 4294967295 // -1"},
		"nested":      {in: length(1, length(1, "snake")+length(2, num(1, 1)+length(3, "你好 \"a\"\n"))) + length(9, ""), want: "1: {\n  1: \"snake\"\n  2: {\n    1: 1\n    3: \"你好 \\\"a\\\"\\n\"\n  }\n}\n9: \"\""},
		"line break":  {in: length(1, "\nabc") + length(2, length(1, strings.Repeat("a", 40))), want: "1: \"\\nabc\"\n2: {\n  1: \"" + strings.Repeat("a", 40) + "\"\n}"},
		"bytes":       {in: length(1, "\x00\x01\xff") + length(2, strings.Repeat("\xff", 70)), want: "1: 00 01 ff // 3 bytes\n2: " + strings.Repeat("ff ", 64) + "… // 70 bytes"},
		"groups":      {in: "\x0b" + num(2, 5) + "\x13\x14\x0c" + num(3, 1), want: "1: {\n  2: 5\n  2: {\n  }\n}\n3: 1"},
		"turned":      {in: length(1, "a\u202eb"), want: `1: "a\u{202e}b"`},
		"cut":         {in: (num(1, 1) + length(2, length(1, "abc")+length(2, "defghi")))[:12], cut: true, want: "1: 1\n2: {\n  1: \"abc\"\n  2: \"d\"\n}"},
		"cut in 你":    {in: length(1, "ab你")[:6], cut: true, want: `1: "ab"`},
		"cut number":  {in: num(1, 1) + "\x10", cut: true, want: "1: 1"},
		"long number": {in: num(fieldMax, 1), want: "536870911: 1"},
	} {
		if b := answer("application/x-protobuf", c.in, c.cut); shown(b) != c.want || b.Format != "Protobuf" || b.Kind != Text || b.Cut != c.cut || !strings.HasPrefix(b.Raw[0], "00000000  ") {
			t.Errorf("%s: %s\n%s\nnot\n%s", name, b.Format, shown(b), c.want)
		}
	}
	if got := marked(answer("application/protobuf", num(1, minus)+length(2, "x"), false)); got != "‹key 1›: ‹number 18446744073709551615›‹comment  // -1\n›‹key 2›: ‹string \"x\"›" {
		t.Error(got)
	}
	// What is none shows as it came.
	for name, in := range map[string]string{"field 0": "\x00\x01", "short": num(1, 1) + "\x12\x05ab", "group left open": "\x0b" + num(1, 1), "other group's end": "\x0b\x14", "wire type 7": "\x0f", "too long a number": "\x08" + strings.Repeat("\xff", 11)} {
		if b := answer("application/protobuf", in, false); b.Format != "" || !strings.HasPrefix(shown(b), "00000000  ") {
			t.Errorf("%s: %s\n%s", name, b.Format, shown(b))
		}
	}
}

func TestFrames(t *testing.T) {
	one, two := num(1, 1), length(2, "two")
	for name, c := range map[string]struct {
		mt, in, want string
		cut          bool
		more         []string
	}{
		"one":        {mt: "application/grpc", in: framed(0, one), want: "1: 1"},
		"empty":      {mt: "application/grpc+proto", in: framed(0, ""), want: "// 0 bytes"},
		"several":    {mt: "application/grpc", in: framed(0, one) + framed(1, zipped(two)), more: []string{"grpc-encoding: gzip"}, want: "// #1\n1: 1\n\n// #2\n2: \"two\""},
		"other":      {mt: "application/grpc", in: framed(1, "\x01\x02"), more: []string{"grpc-encoding: snappy"}, want: "// snappy\n01 02 // 2 bytes"},
		"no gzip":    {mt: "application/grpc", in: framed(1, "\x01\x02"), more: []string{"grpc-encoding: gzip"}, want: "// gzip\n01 02 // 2 bytes"},
		"cut":        {mt: "application/grpc", in: framed(0, one) + framed(0, two)[:8], cut: true, want: "// #1\n1: 1\n\n// #2\n2: \"t\""},
		"cut empty":  {mt: "application/grpc", in: framed(0, two)[:5], cut: true, want: "…"},
		"cut zipped": {mt: "application/grpc", in: framed(1, zipped(two))[:5], cut: true, more: []string{"grpc-encoding: gzip"}, want: "…"},
		"zipped 0":   {mt: "application/grpc", in: framed(1, ""), more: []string{"grpc-encoding: gzip"}, want: "// 0 bytes"},
		"deflate":    {mt: "application/grpc", in: framed(1, deflated(one)) + framed(1, deflated(two)), more: []string{"grpc-encoding: deflate"}, want: "// #1\n1: 1\n\n// #2\n2: \"two\""},
		"too much": {mt: "application/grpc-web", in: framed(1, zipped(length(1, strings.Repeat("\xff", 300<<10)))) + framed(1, zipped(two)) + framed(1, zipped(two)) + framed(0x81, zipped("grpc-status:0\r\n")),
			more: []string{"grpc-encoding: gzip"}, want: "// #1\n1: " + strings.Repeat("ff ", 64) + "… // 262140 bytes\n…\n\n…\n\ngrpc-status: 0\n"},
		"cut header": {mt: "application/grpc", in: framed(0, one) + "\x00\x00", cut: true, want: "1: 1"},
		"web":        {mt: "application/grpc-web+proto", in: framed(0, one) + framed(0x80, "grpc-status:0\r\ngrpc-message:ok\r\n"), want: "1: 1\n\ngrpc-status: 0\ngrpc-message: ok\n"},
		"web text": {mt: "application/grpc-web-text", in: base64.StdEncoding.EncodeToString([]byte(framed(0, one))) + base64.StdEncoding.EncodeToString([]byte(framed(0x80, "grpc-status:0\r\n"))),
			want: "1: 1\n\ngrpc-status: 0\n"},
		"connect": {mt: "application/connect+proto", in: framed(1, zipped(one)) + framed(2, `{"metadata":{}}`), more: []string{"connect-content-encoding: gzip"}, want: "1: 1\n\n{\n  \"metadata\": {}\n}"},
	} {
		if b := answer(c.mt, c.in, c.cut, c.more...); shown(b) != c.want || !strings.HasPrefix(b.Format, "Protobuf (") {
			t.Errorf("%s: %s\n%s\nnot\n%s", name, b.Format, shown(b), c.want)
		}
	}
	for name, in := range map[string]string{"flags": framed(4, one), "short": framed(0, two)[:6], "header": framed(0, one) + "\x00"} {
		if b := answer("application/grpc", in, false); b.Format != "" || !strings.HasPrefix(shown(b), "00000000  ") {
			t.Errorf("%s: %s\n%s", name, b.Format, shown(b))
		}
	}
	if b := answer("application/grpc-web-text", "no base64!", false); b.Format != "" || shown(b) != "no base64!" {
		t.Errorf("%+v", b)
	}
}

func TestProtobufBounds(t *testing.T) {
	deep := ""
	for len(deep) < 60<<10 {
		deep = length(1, deep)
	}
	var bomb strings.Builder
	for range 50 {
		bomb.WriteString(framed(1, zipped(strings.Repeat("\x08\x01", 1<<20))))
	}
	for name, b := range map[string]*Body{
		"deep":       answer("application/protobuf", deep, false),
		"groups":     answer("application/protobuf", strings.Repeat("\x0b", deepCheck)+strings.Repeat("\x0c", deepCheck), false),
		"many":       answer("application/protobuf", strings.Repeat("\x08\x01", 128<<10), false),
		"frames":     answer("application/grpc", strings.Repeat(framed(0, ""), 50<<10), false),
		"at the end": answer("application/grpc", framed(1, zipped(length(1, strings.Repeat("a", 300<<10))))+framed(0, num(1, 1)), false, "grpc-encoding: gzip"),
		"trailer":    answer("application/grpc-web", framed(0x80, strings.Repeat("\n", 256<<10)), false),
		"zipped":     answer("application/grpc", strings.Repeat(framed(1, zipped("")), 9000), false, "grpc-encoding: gzip"),
		"bomb":       answer("application/grpc", bomb.String(), false, "grpc-encoding: gzip"),
	} {
		n, runs := len(shown(b)), 0
		for _, l := range b.Blocks {
			runs += len(l)
		}
		if b.Format == "" || name != "at the end" && n > linesMax+1<<10 || runs > runsMax+1+len(b.Blocks) {
			t.Errorf("%s: %q, %d bytes in %d runs", name, b.Format, n, runs)
		}
		if strings.HasSuffix(shown(b), "…\n…") {
			t.Errorf("%s: twice", name)
		}
		if name != "deep" && name != "groups" && !strings.HasSuffix(shown(b), "\n…") {
			t.Errorf("%s: it does not say that there is more", name)
		}
	}
}

func TestProtobufText(t *testing.T) {
	for _, in := range []string{length(1, "a"), strings.Repeat(length(1, num(1, 1)), 9000), "\x00\x01", strings.Repeat("\xff", 9000)} {
		h := []string{"content-type: application/protobuf"}
		if got, want := ProtobufText(h, []byte(in), false), shown(Protobuf(h, []byte(in), false)); got != want {
			t.Errorf("%.80q, not %.80q", got, want)
		}
	}
	if ProtobufText(nil, nil, false) != "" {
		t.Error("of nothing")
	}
}

func FuzzProtobuf(f *testing.F) {
	for _, s := range []string{num(1, 150), length(1, length(2, "a\n")), "\x0b\x0c", framed(0, num(1, 1)), framed(1, zipped("\x08\x01")), framed(0x80, "a:b\r\n"), "CAE=CAE=", fixed64(1, 1)} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Fuzz(func(t *testing.T, data []byte, cut bool) {
		for _, mt := range []string{"application/protobuf", "application/grpc", "application/grpc-web-text", "application/connect+proto"} {
			b := Protobuf([]string{"content-type: " + mt, "grpc-encoding: gzip", "connect-content-encoding: deflate"}, data, cut)
			if b == nil {
				if len(data) > 0 {
					t.Fatal("nothing")
				}
				continue
			}
			if got := shown(b); !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\x1b\u202e") {
				t.Fatalf("%s: %q", mt, got)
			}
		}
	})
}

func BenchmarkProtobuf(b *testing.B) {
	in := []byte(strings.Repeat(length(1, num(1, 5)+length(2, "a name")+length(3, num(1, 1)+num(2, 7))), 3000))
	h := []string{"content-type: application/protobuf"}
	b.Run("blocks", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			Protobuf(h, in, false)
		}
	})
	b.Run("text", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ProtobufText(h, in, false)
		}
	})
}
