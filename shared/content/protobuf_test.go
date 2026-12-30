package content

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// proto is the message that a text stands for.
func proto(t testing.TB, text string) []byte {
	t.Helper()
	b, err := protobuf.Message.Bytes(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEditProtobuf(t *testing.T) {
	const doc = `1: { 1: "85" 2: 5 }
1: { 1: "Bo" 2: 6 }
2: double 1.5
3: fixed32 7
4: group { 1: "in" }
5: hex 08ff
6: float 0.5
7: fixed64 9`
	for _, c := range []struct{ action, field, value, from, to string }{
		{Replace, "1.1", "Cy", "", `1: { 1: "Cy" 2: 5 } 1: { 1: "Cy" 2: 6 }`},
		{Replace, "1[1].1", "Cy", `"Bo"`, `"Cy"`},
		{Replace, "1[0].*", "7", `1: "85" 2: 5`, `1: "7" 2: 7`},
		{Replace, "1[0].2", "-1", `2: 5`, `2: -1`},
		{Replace, "1[0].2", "true", `2: 5`, `2: 1`},
		{Replace, "1[0].2", "x", "", ""},
		{Replace, "1[0].2", "1.5", "", ""},
		{Replace, "2", "2", `2: double 1.5`, `2: double 2`},
		{Replace, "3", "8", `fixed32 7`, `fixed32 8`},
		{Replace, "3", "4294967296", "", ""},
		{Replace, "4.1", "out", `"in"`, `"out"`},
		{Replace, "6", "0.25", `float 0.5`, `float 0.25`},
		{Replace, "7", "10", `fixed64 9`, `fixed64 10`},
		{Replace, "5", "1", "", ""},
		{Replace, "5", "x", `hex 08ff`, `"x"`},
		{Replace, "5", `{"a":1}`, "", ""},
		{Replace, "1[0]", "x", "", ""},
		{Replace, "1.1.*", "1", "", ""},
		{Append, "2", "3", `fixed64 9`, "fixed64 9\n2: double 3"},
		{Append, "6", "3", `fixed64 9`, "fixed64 9\n6: float 3"},
		{Append, "4.1", "7", `"in"`, `"in" 1: "7"`},
		{Replace, "9", "1", "", ""},
		{Replace, "name", "1", "", ""},
		{Replace, "0", "1", "", ""},
		{Append, "536870912", "1", "", ""},
		{Append, "1[0].3", "new", `2: 5`, `2: 5 3: "new"`},
		{Append, "8", "3", `fixed64 9`, `fixed64 9 8: 3`},
		{Append, "3", "3", `fixed64 9`, `fixed64 9 3: fixed32 3`},
		{Append, "1[0]", "3", "", ""},
		{"remove", "1", "", "1: { 1: \"85\" 2: 5 }\n1: { 1: \"Bo\" 2: 6 }", ""},
		{"remove", "1[0]", "", "1: { 1: \"85\" 2: 5 }", ""},
		{"remove", "4", "", `4: group { 1: "in" }`, ""},
	} {
		remove := c.action == "remove"
		if remove {
			c.action = Replace
		}
		want, changed := doc, c.from != "" || c.to != ""
		switch {
		case c.from != "":
			if want = strings.Replace(doc, c.from, c.to, 1); want == doc {
				t.Fatalf("%+v: a wrong test", c)
			}
		case changed:
			want = c.to + doc[strings.Index(doc, "\n2: double"):]
		}
		out, n := fieldRule(t, c.action, c.field, c.value, remove).EditProtobuf(proto(t, doc))
		if !bytes.Equal(out, proto(t, want)) || (n > 0) != changed {
			text, _ := protobuf.Message.Text(out, "", 1<<20)
			t.Errorf("%s %s %s: %d\n%s", c.action, c.field, c.value, n, text)
		}
	}
	for _, b := range []string{"hello", "\x0a\x05sn"} {
		if out, n := fieldRule(t, Append, "1", "x", false).EditProtobuf([]byte(b)); n != 0 || string(out) != b {
			t.Errorf("%q: %q", b, out)
		}
	}
	all := bytes.Repeat([]byte("\x08\x01"), 20000)
	if out, n := fieldRule(t, Replace, "1", "2", false).EditProtobuf(all); n != 0 || !bytes.Equal(out, all) {
		t.Errorf("%d places", n)
	}
}

func FuzzEditProtobuf(f *testing.F) {
	f.Add([]byte("\x0a\x02\x08\x01\x13\x08\x01\x14"), "1.1")
	f.Add([]byte("\x13\x08\x01\x14"), "2.*")
	f.Fuzz(func(t *testing.T, doc []byte, field string) {
		p, err := ParseField(field)
		if err != nil {
			return
		}
		was := bytes.Clone(doc)
		for _, r := range []*Rule{{Action: Replace, Replace: "7", Field: &p}, {Action: Append, Replace: `"x"`, Field: &p}, {Action: Replace, Remove: true, Field: &p}} {
			out, n := r.EditProtobuf(doc)
			if !bytes.Equal(doc, was) || n == 0 && !bytes.Equal(out, was) || n > 0 && !protobuf.Fits(out, false) {
				t.Fatalf("%q: %q", was, out)
			}
		}
	})
}

func through(t *testing.T, h http.Header, body io.Reader, rules ...*Rule) ([]byte, int, error) {
	t.Helper()
	n := 0
	p := NewPlan(rules, h, false, nil, func(*Rule) { n++ })
	if p == nil {
		t.Fatal("no plan")
	}
	b, err := io.ReadAll(p.Wrap(io.NopCloser(body), h.Get("Content-Encoding"), func() {}))
	return b, n, err
}

func TestProtobufBodies(t *testing.T) {
	zip := func(s string) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = io.WriteString(w, s)
		_ = w.Close()
		return b.String()
	}
	frame := func(flag byte, s string) string { return string([]byte{flag, 0, 0, 0, byte(len(s))}) + s }
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	const five, six = "\x08\x05", "\x08\x06"
	r := fieldRule(t, Replace, "1", "6", false)
	end := frame(0x80, "grpc-status: 0\r\n")
	big := "\x00\x00\x20\x00\x05\x12\x80\x80\x80\x01" + strings.Repeat("a", 2<<20)
	for name, c := range map[string]struct {
		kind, encoding, frames, in, out string
		n                               int
	}{
		"message":   {"application/x-protobuf", "", "", five, six, 1},
		"zipped":    {"application/x-protobuf", "gzip", "", zip(five), six, 1},
		"empty":     {"application/x-protobuf", "", "", "", "", 0},
		"no such":   {"application/x-protobuf", "", "", "hello", "hello", 0},
		"grpc":      {"application/grpc+proto", "", "", frame(0, five) + frame(0, "") + frame(0, five), frame(0, six) + frame(0, "") + frame(0, six), 2},
		"zipped 1":  {"application/grpc", "", "gzip", frame(1, zip(five)) + frame(0, five) + frame(1, zip("\x10\x05")), frame(0, six) + frame(0, six) + frame(1, zip("\x10\x05")), 2},
		"unknown":   {"application/grpc", "", "zstd", frame(1, "??") + frame(0, five), frame(1, "??") + frame(0, six), 1},
		"web":       {"application/grpc-web+proto", "", "", frame(0, five) + end, frame(0, six) + end, 1},
		"no frames": {"application/grpc", "", "", "\x09\x00\x00\x00\x00\x05", "\x09\x00\x00\x00\x00\x05", 0},
		"rest":      {"application/grpc", "", "", frame(0, five) + "\x00\x00", frame(0, six) + "\x00\x00", 1},
		"huge":      {"application/grpc", "", "", "\x00\xff\x00\x00\x00" + five, "\x00\xff\x00\x00\x00" + five, 0},
		"after big": {"application/grpc", "", "", big + frame(0, five), big + frame(0, six), 1},
		"connect":   {"application/connect+proto", "", "", frame(0, five) + frame(2, "{}"), frame(0, six) + frame(2, "{}"), 1},
	} {
		h := http.Header{"Content-Type": {c.kind}}
		if c.encoding != "" {
			h.Set("Content-Encoding", c.encoding)
		}
		if c.frames != "" {
			h.Set(protobuf.FormatOf(c.kind).EncodingHeader(), c.frames)
		}
		for _, slow := range []bool{false, true} {
			var in io.Reader = strings.NewReader(c.in)
			if slow {
				in = iotest.OneByteReader(in)
			}
			b, n, err := through(t, h, in, r)
			if string(b) != c.out || n != c.n || err != nil {
				t.Errorf("%s: %q %d %v", name, b, n, err)
			}
		}
	}
	h := http.Header{"Content-Type": {"application/grpc-web-text"}}
	for _, in := range []string{b64(frame(0, five)) + b64(end), b64(frame(0, five) + end)} {
		b, n, err := through(t, h, iotest.OneByteReader(strings.NewReader(in)), r)
		if got, ok := protobuf.Base64(b, false); !ok || string(got) != frame(0, six)+end || n != 1 || err != nil {
			t.Errorf("%q %d %v", b, n, err)
		}
	}
	if b, _, err := through(t, h, strings.NewReader("AAAA????"), r); string(b) != "AAAA????" || err != nil {
		t.Errorf("%q %v", b, err)
	}
	h = http.Header{"Content-Type": {"application/x-protobuf"}}
	long := "\x12\x80\x80\x80\x01" + strings.Repeat("a", 2<<20)
	if b, _, err := through(t, h, strings.NewReader(long), r); string(b) != long || err != nil {
		t.Errorf("%d bytes %v", len(b), err)
	}
	gone := errors.New("gone")
	if _, _, err := through(t, h, io.MultiReader(strings.NewReader(five), iotest.ErrReader(gone)), r); !errors.Is(err, gone) {
		t.Error(err)
	}
	// One frame goes on before the next one comes.
	pr, pw := io.Pipe()
	p := NewPlan([]*Rule{r}, http.Header{"Content-Type": {"application/grpc"}}, false, nil, func(*Rule) {})
	out := p.Wrap(pr, "", func() {})
	go func() { _, _ = io.WriteString(pw, frame(0, five)+"\x00") }()
	got := make([]byte, 7)
	if _, err := io.ReadFull(out, got); err != nil || string(got) != frame(0, six) {
		t.Errorf("%q %v", got, err)
	}
	_ = pw.Close()
	text := &Rule{Action: Replace, Pattern: "a", Replace: "b"}
	if NewPlan([]*Rule{text}, h, true, nil, nil) != nil {
		t.Error("a rule for texts")
	}
}

func TestEditBinary(t *testing.T) {
	n := 0
	rules := []*Rule{{Action: Replace, Pattern: "a"}, fieldRule(t, Replace, "1", "6", false), fieldRule(t, Append, "2", "x", false)}
	if b := EditBinary(rules, []byte("\x08\x05"), func(*Rule) { n++ }); string(b) != "\x08\x06\x12\x01x" || n != 2 {
		t.Errorf("%q %d", b, n)
	}
	id := "\x0a\x24" + strings.Repeat("k", 36) // it looks like a text
	if b := EditBinary(rules[:2], []byte(id), func(*Rule) {}); string(b) != "\x0a\x016" {
		t.Errorf("%q", b)
	}
	if b := EditBinary(rules, []byte("85"), func(*Rule) {}); string(b) != "85" {
		t.Errorf("%q", b)
	}
}

// Many small messages can be large when they are unzipped.
func TestProtobufRoom(t *testing.T) {
	msg := append([]byte("\x08\x05\x12\x80\x80\x3c"), make([]byte, 960<<10)...)
	if !protobuf.Fits(msg, false) {
		t.Fatal("a wrong test")
	}
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write(msg)
	_ = w.Close()
	one := append([]byte{1, 0, 0, byte(zipped.Len() >> 8), byte(zipped.Len())}, zipped.Bytes()...)
	in := bytes.Repeat(one, 16)
	h := http.Header{"Content-Type": {"application/grpc"}, "Grpc-Encoding": {"gzip"}}
	n := 0
	start := func(dir string) *editBody {
		r := *fieldRule(t, Replace, "1", "6", false)
		r.Direction = dir
		none := *fieldRule(t, Replace, "9", "6", false) // which matches nothing
		none.Direction = dir
		return NewPlan([]*Rule{&r, &none}, h, false, nil, func(*Rule) { n++ }).Wrap(io.NopCloser(bytes.NewReader(in)), "", func() {}).(*editBody)
	}
	b := start(Download)
	if _, err := b.Read(make([]byte, 1)); err != nil || b.out.Len() > 2<<20 || jsonKept[Download].Load() < int64(len(msg)) {
		t.Errorf("%d bytes wait, %d are counted: %v", b.out.Len(), jsonKept[Download].Load(), err)
	}
	if rest, err := io.ReadAll(b); err != nil || len(rest)+1 != 16*(5+len(msg)) || n != 16 {
		t.Errorf("%d bytes, %d hits, %v", len(rest), n, err)
	}
	for _, dir := range []string{Download, Upload} {
		if v := jsonKept[dir].Load(); v != 0 {
			t.Errorf("%d are counted", v)
		}
		jsonKept[dir].Add(jsonRoom)
		b, n = start(dir), 0
		got, err := io.ReadAll(b)
		if dir == Upload && err == nil || dir == Download && (err != nil || !bytes.Equal(got, in)) || n != 0 {
			t.Errorf("%s without room: %d bytes, %d hits, %v", dir, len(got), n, err)
		}
		jsonKept[dir].Add(-jsonRoom)
		if v := jsonKept[dir].Load(); v != 0 {
			t.Errorf("%d are counted", v)
		}
	}
}
