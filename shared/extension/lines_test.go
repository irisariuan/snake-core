package extension

import (
	"fmt"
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
		{was, &was, " 1 a\n 2 b\n 3 c\n 4 d\n"},
	} {
		if got := text(CodeLines(c.code, c.before)); got != c.want {
			t.Errorf("%q:\n%s\nwant\n%s", c.code, got, c.want)
		}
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
