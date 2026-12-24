package extension

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func text(lines []Shown) string {
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "%1s%d %s\n", l.Kind, l.Number, l.Text)
	}
	return b.String()
}

func TestCodeLines(t *testing.T) {
	was := "a\nb\nc\nd"
	for _, c := range []struct {
		code   string
		before *string
		want   string
	}{
		{"x\r\ny\u202e", nil, " 1 x\n 2 y\\u{202E}\n"},
		{"a\nB\nc\nd\ne", &was, " 1 a\n-0 b\n+2 B\n 3 c\n 4 d\n+5 e\n"},
		{"c\nd", &was, "-0 a\n-0 b\n 1 c\n 2 d\n"},
		// JavaScript ends the comment there; an editor counts one line.
		{"// a\u2028b()\rc()\nd", nil, " 1 // a\\u{2028}\n 0 b()\\u{D}\n 0 c()\n 2 d\n"},
		{"a\r\nb\nc\nd", &was, "-0 a\n+1 a\\u{D}\n 2 b\n 3 c\n 4 d\n"},
		{was, &was, " 1 a\n 2 b\n 3 c\n 4 d\n"},
	} {
		if got := text(CodeLines(c.code, c.before)); got != c.want {
			t.Errorf("%q:\n%s\nwant\n%s", c.code, got, c.want)
		}
	}
	for _, r := range "\u034f\u17b4\u2800\u2065\ufff0\U000e0080\u00a0\u3000\u3164\u200b\ufe0f\x07" {
		if l := CodeLines("a"+string(r)+"b", nil)[0]; !l.Odd || l.Text != fmt.Sprintf("a\\u{%X}b", r) {
			t.Errorf("%U: %+v", r, l)
		}
	}
	if l := CodeLines("\tif (a) \\u{202E} // ä 漢字 🙂", nil)[0]; l.Odd {
		t.Errorf("%+v", l)
	}
	// Code that has nothing in common with the old one is still shown whole,
	// and soon.
	var a, b strings.Builder
	for i := range 60000 {
		fmt.Fprintf(&a, "%d\n", i)
		fmt.Fprintf(&b, "%d\n", -i-1)
	}
	old, began := a.String(), time.Now()
	if n := len(CodeLines(b.String(), &old)); n != 120001 {
		t.Error(n)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Error(d)
	}
}

func TestMessageLines(t *testing.T) {
	one, two := `{"a":1,"b":[1,2]}`, `{"a":2,"b":[1,2]}`
	m := Message{URL: "https://example.com/x", Method: "GET", Status: 200, Headers: map[string][]string{"b": {"2"}, "a": {"1", "3"}}, Body: &one}
	n := m
	n.Body = &two
	want := " 1 200\n 2 a: 1\n 3 a: 3\n 4 b: 2\n 5 \n 6 {\n-0   \"a\": 1,\n+7   \"a\": 2,\n 8   \"b\": [\n 9     1,\n 10     2\n 11   ]\n 12 }\n"
	if got := text(MessageLines(m, &n)); got != want {
		t.Errorf("%s", got)
	}
	long := strings.Repeat("x\n", 1<<19)
	m = Message{URL: "https://example.com/", Method: "POST", Body: &long}
	got := MessageLines(m, nil)
	if len(got) != linesMost+1 || got[0].Text != "POST https://example.com/" || got[0].Kind != "" {
		t.Errorf("%d %+v", len(got), got[0])
	}
}

// What changed is seen wherever it is.
func TestMessageLinesChange(t *testing.T) {
	line, lines := strings.Repeat("é", 1<<16), strings.Repeat("x\n", 20000)
	for name, c := range map[string][2]string{
		"in a long line":     {line + "a" + line, line + "b" + line},
		"after many lines":   {lines + "a\n" + lines, lines + "b\n" + lines},
		"the last line end":  {"a\n", "a"},
		"only line ends":     {"a\r\nb", "a\nb"},
		"blanks in JSON":     {`{"a": 1}`, `{"a":1}`},
		"everything":         {strings.Repeat("a\n", 20000), strings.Repeat("b\n", 20000)},
		"deep in a long one": {`{"a":"` + line + `1"}`, `{"a":"` + line + `2"}`},
	} {
		m := Message{URL: "https://example.com/", Method: "GET", Body: &c[0]}
		n := m
		n.Body = &c[1]
		out := MessageLines(m, &n)
		var gone, added []string
		size := 0
		for _, l := range out {
			switch size += len(l.Text); l.Kind {
			case "-":
				gone = append(gone, l.Text)
			case "+":
				added = append(added, l.Text)
			}
		}
		if len(gone)+len(added) == 0 || len(gone) == len(added) && slices.Equal(gone, added) || len(out) > 2*linesMost || size > 100<<10 {
			t.Errorf("%s: %d lines, %d bytes, %.50q %.50q", name, len(out), size, gone, added)
		}
		if name == "after many lines" && (len(added) != 1 || out[slices.IndexFunc(out, func(l Shown) bool { return l.Kind == "+" })].Number != 20003) {
			t.Errorf("%s: %+v", name, added)
		}
	}
}

func TestIndent(t *testing.T) {
	for _, s := range []string{`{}`, `[]`, `[[],{}]`, `{"a":[1,"x,\"[",{"b":null}],"c":{}}`, ` [ 1 , 2.5e3 ] `, `[[[1]]]`} {
		var want bytes.Buffer
		json.Indent(&want, []byte(strings.TrimSpace(s)), "", "  ")
		var got strings.Builder
		if !indent(&got, s) || got.String() != want.String() {
			t.Errorf("%s:\n%s", s, got.String())
		}
	}
	var before, after runtime.MemStats
	deep := strings.Repeat("[", 9999) + strings.Repeat("1,", 1<<16) + "1" + strings.Repeat("]", 9999)
	runtime.ReadMemStats(&before)
	MessageLines(Message{Method: "GET", Body: &deep}, nil)
	if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 20<<20 {
		t.Error(after.TotalAlloc - before.TotalAlloc)
	}
}
