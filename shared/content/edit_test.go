package content

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseField(t *testing.T) {
	for in, want := range map[string]int{"$": 0, "a": 1, "$.a.b": 2, "$[0]": 1, "a[0].b": 3, "a.0.b": 3, "a[*]": 2, "*.x": 2, `"a.b".c`: 2, `a["b]"]`: 2, "a b.ü": 2, "$x": 1} {
		if f, err := ParseField(in); err != nil || len(f) != want {
			t.Errorf("%s: %v %v", in, f, err)
		}
	}
	for _, in := range []string{"", ".", "a.", ".a", "a..b", "a[", "a[]", "a[x]", "a[0", "a]", `"a`, `"a"b`, "a[0]b", "$.", `a"b"`, strings.Repeat("a", 600), strings.Repeat("a.", 40) + "a"} {
		if f, err := ParseField(in); err == nil {
			t.Errorf("%q was taken: %v", in, f)
		}
	}
}

func fieldRule(t testing.TB, action, field, value string, remove bool) *Rule {
	t.Helper()
	f, err := ParseField(field)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Rule{Index: 1, Direction: Download, Where: Body, Action: action, Field: &f, Remove: remove}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if !remove {
		r.Replace = JSONValue(value, false)
	}
	return r
}

func TestEditJSON(t *testing.T) {
	const doc = `{ "user": {"name": "Al", "id": 12345678901234567890, "tags": ["a", "b" ] },
 "a.b": 1.0, "list": [{"p":1,"q":[]},{"p":2},{}], "e": {}, "n\u0061me": "x}" }`
	for _, c := range []struct{ action, field, value, from, to string }{
		{Replace, "user.name", "Bob", `"Al"`, `"Bob"`},
		{Replace, "user.id", "5", `12345678901234567890`, `5`},
		{Replace, `"a.b"`, `"5"`, `1.0`, `"5"`},
		{Replace, "name", "y", `"x}"`, `"y"`},
		{Replace, "list[1].p", "true", `"p":2`, `"p":true`},
		{Replace, "list.*.p", "0", `[{"p":1,"q":[]},{"p":2},{}]`, `[{"p":0,"q":[]},{"p":0},{}]`},
		{Replace, "e", `{"z": []}`, `"e": {}`, `"e": {"z": []}`},
		{Replace, "missing", "1", "", ""},
		{Replace, "user.name.x", "1", "", ""},
		{Append, "user.tags", "c", `"b" ]`, `"b","c" ]`},
		{Append, "list[0].q", "1", `[]}`, `[1]}`},
		{Append, "user.vip", "true", `"b" ] }`, `"b" ],"vip":true }`},
		{Append, "e.x", "<", `"e": {}`, `"e": {"x":"<"}`},
		{Append, "user.name", "x", "", ""},
		{Append, "list.*.p", "9", `{}],`, `{"p":9}],`},
		{"remove", "user.name", "", `"name": "Al", "id"`, `"id"`},
		{"remove", "user.id", "", `, "id": 12345678901234567890`, ``},
		{"remove", "user.tags", "", `, "tags": ["a", "b" ]`, ``},
		{"remove", "user.tags[0]", "", `["a", "b" ]`, `["b" ]`},
		{"remove", "user.tags[1]", "", `["a", "b" ]`, `["a" ]`},
		{"remove", "user.tags[*]", "", `["a", "b" ]`, `[ ]`},
		{"remove", "list.*.p", "", `[{"p":1,"q":[]},{"p":2},{}]`, `[{"q":[]},{},{}]`},
		{"remove", "e.x", "", "", ""},
	} {
		remove := c.action == "remove"
		if remove {
			c.action = Replace
		}
		out, n := fieldRule(t, c.action, c.field, c.value, remove).EditJSON([]byte(doc))
		want := doc
		if c.from != "" {
			if want = strings.Replace(doc, c.from, c.to, 1); want == doc {
				t.Fatalf("%+v: a wrong test", c)
			}
		}
		if string(out) != want || (n > 0) != (c.from != "") || !json.Valid(out) {
			t.Errorf("%s %s remove=%v: %d\n%s\n%s", c.action, c.field, remove, n, out, want)
		}
	}
	dup := []byte(`{"a":1,"b":2,"a":3,"c":4,"a":5}`)
	if out, n := fieldRule(t, Replace, "a", "", true).EditJSON(dup); n != 3 || string(out) != `{"b":2,"c":4}` {
		t.Errorf("%d %s", n, out)
	}
	if out, n := fieldRule(t, Append, "$", "1", false).EditJSON([]byte(" [ ]\n")); n != 1 || string(out) != " [1 ]\n" {
		t.Errorf("%d %s", n, out)
	}
	big := []byte("[" + strings.Repeat("0,", 300000) + "0]")
	if out, n := fieldRule(t, Replace, "*", strings.Repeat("x", 1000), false).EditJSON(big); n != 0 || len(out) != len(big) {
		t.Errorf("%d places, %d bytes", n, len(out))
	}
}

func FuzzEditJSON(f *testing.F) {
	f.Add(`{"a":[1,{"b":"\"]"}],"c":{}}`, "a.*.b")
	f.Add(`[[],[1 , 2]]`, "*[0]")
	f.Fuzz(func(t *testing.T, doc, field string) {
		p, err := ParseField(field)
		if err != nil {
			return
		}
		for _, r := range []*Rule{{Action: Replace, Replace: "7", Field: &p}, {Action: Append, Replace: "7", Field: &p}, {Action: Replace, Remove: true, Field: &p}} {
			if r.Remove && len(p) == 0 {
				continue
			}
			if out, n := r.EditJSON([]byte(doc)); n > 0 && !json.Valid(out) || n == 0 && string(out) != doc {
				t.Errorf("%q %q %+v: %q", doc, field, r, out)
			}
		}
	})
}

func TestEditStages(t *testing.T) {
	add, _ := Rule{Index: 1, Where: Body, Action: Append, Replace: "<end>"}.Compile()
	text, _ := rule(Download, Body, "end", Replace, "END", false).Compile()
	field := fieldRule(t, Replace, "a", "2", false)
	run := func(rules []*Rule, s string, chunk int, cut bool) string {
		var out bytes.Buffer
		c := newChain(rules, func(*Rule) {}, func(b []byte) error { out.Write(b); return nil })
		for i := 0; i < len(s); i += chunk {
			_ = c.write([]byte(s[i:min(len(s), i+chunk)]))
		}
		if cut {
			_ = c.end()
		} else {
			_ = c.close()
		}
		c.free()
		return out.String()
	}
	long := `{"a":1,"b":"` + strings.Repeat("x", ScanLimit) + `"}`
	for _, chunk := range []int{1, 7, 1 << 20} {
		for _, c := range []struct {
			rules    []*Rule
			in, want string
			cut      bool
		}{
			{[]*Rule{add}, "abc", "abc<end>", false},
			{[]*Rule{add}, "abc", "abc", true},
			{[]*Rule{add, text}, "abc", "abc<END>", false},
			{[]*Rule{text, add}, "the end", "the END<end>", false},
			{[]*Rule{field}, ` {"a":1}`, ` {"a":2}`, false},
			{[]*Rule{field}, `{"a":1}`, `{"a":2}`, true},
			{[]*Rule{field}, `{"a":1`, ``, true},
			{[]*Rule{field}, "\xef\xbb\xbf{\"a\":1}\n\x1e[{}] {\"a\":\"}\\\"\"}", "\xef\xbb\xbf{\"a\":2}\n\x1e[{}] {\"a\":2}", false},
			{[]*Rule{field}, `{"a":1}; {"a":1}`, `{"a":2}; {"a":1}`, false},
			{[]*Rule{field}, `x{"a":1}`, `x{"a":1}`, false},
			{[]*Rule{field}, `{"a":1`, `{"a":1`, false},
			{[]*Rule{field}, `hello`, `hello`, false},
			{[]*Rule{field, add}, `{"a":1}`, `{"a":2}<end>`, false},
			{[]*Rule{field}, "", "", false},
		} {
			if got := run(c.rules, c.in, chunk, c.cut); got != c.want {
				t.Errorf("%d %q: %q, want %q", chunk, c.in, got, c.want)
			}
		}
		if chunk > 1 {
			if got := run([]*Rule{field, add}, long, chunk, false); got != long+"<end>" {
				t.Errorf("a long document: %d bytes", len(got))
			}
		}
	}
	if n := jsonKept[Download].Load(); n != 0 {
		t.Errorf("%d bytes are still kept", n)
	}
	if b, err := Apply([]*Rule{field}, []byte(`{"a":1}`), func(*Rule) {}); err != nil || string(b) != `{"a":2}` {
		t.Errorf("%s %v", b, err)
	}
}

func TestEditPlans(t *testing.T) {
	add, _ := Rule{Where: Body, Action: Append, Replace: "x"}.Compile()
	field := fieldRule(t, Replace, "a", "2", false)
	for _, c := range []struct {
		h    http.Header
		want int // rules that stay
	}{
		{http.Header{"Content-Type": {"application/json"}}, 2},
		{http.Header{"Content-Type": {"text/plain"}, "Content-Range": {"bytes 0-1/5"}}, 0},
	} {
		p := NewPlan([]*Rule{add, field}, c.h, false, nil, func(*Rule) {})
		if got := p; c.want == 0 && got != nil || c.want > 0 && (got == nil || len(got.rules) != c.want || !got.Edits || !got.Replaces) {
			t.Errorf("%v: %+v", c.h, p)
		}
	}
	// A body that is cut off gets nothing put behind it.
	p := NewPlan([]*Rule{add}, http.Header{"Content-Type": {"text/plain"}}, false, nil, func(*Rule) {})
	b, err := io.ReadAll(p.Wrap(io.NopCloser(io.MultiReader(strings.NewReader("ab"), failed{io.ErrUnexpectedEOF})), "", func() {}))
	if string(b) != "ab" || err != io.ErrUnexpectedEOF {
		t.Errorf("%q %v", b, err)
	}
}

func TestHeaderEdits(t *testing.T) {
	h := http.Header{"Cookie": {"a", "b"}, "X-A": {"1"}}
	var rules []*Rule
	for _, e := range []HeaderEdit{{SetHeader, "x-a", "2"}, {AddHeader, "X-a", "3"}, {DeleteHeader, "cookie", ""}, {DeleteHeader, "X-None", ""}} {
		r, _ := Rule{Where: Headers, Action: Header, Header: &e}.Compile()
		rules = append(rules, r)
	}
	n := 0
	if EditHeaders(rules, h, func(*Rule) { n++ }) || n != 3 || len(h) != 1 || strings.Join(h["X-A"], " ") != "2 3" {
		t.Errorf("%d %v", n, h)
	}
}

func TestPace(t *testing.T) {
	p := Pace{Rate: 20000}
	start := time.Now()
	b, err := io.ReadAll(p.Body(context.Background(), io.NopCloser(strings.NewReader(strings.Repeat("x", 6000)))))
	if d := time.Since(start); err != nil || len(b) != 6000 || d < 280*time.Millisecond {
		t.Errorf("%d bytes in %v, %v", len(b), d, err)
	}
	slow := Pace{Rate: 100}
	body := slow.Body(context.Background(), io.NopCloser(strings.NewReader(strings.Repeat("x", 6000))))
	time.AfterFunc(50*time.Millisecond, func() { _ = body.Close() })
	start = time.Now()
	if _, err := io.ReadAll(body); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("a closed body: %v after %v", err, time.Since(start))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := (&Pace{Delay: time.Minute}).Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}

// What a site or an app sends cannot make the editor keep much.
func TestJSONRoom(t *testing.T) {
	many := []byte("[" + strings.Repeat("{},", 300000) + "{}]")
	if out, n := fieldRule(t, Append, "*.x", "1", false).EditJSON(many); n != 0 || len(out) != len(many) {
		t.Errorf("%d places, %d bytes", n, len(out))
	}
	doc := `{"a":1,"b":"` + strings.Repeat("x", ScanLimit-100) + `"`
	for _, dir := range []string{Download, Upload} {
		r := *fieldRule(t, Replace, "a", "2", false)
		r.Direction = dir
		var open []*chain
		var err error
		for range 10 {
			c := newChain([]*Rule{&r}, func(*Rule) {}, func([]byte) error { return nil })
			open = append(open, c)
			err = errors.Join(err, c.write([]byte(doc)))
		}
		if errors.Is(err, errNoRoom) != (dir == Upload) {
			t.Errorf("%s: %v", dir, err)
		}
		if b, err := Apply([]*Rule{&r}, []byte(`{"a":1}`), func(*Rule) {}); err != nil || string(b) != `{"a":2}` {
			t.Errorf("%s: a small one: %s %v", dir, b, err)
		}
		for _, c := range open {
			c.free()
		}
		if n := jsonKept[dir].Load(); n != 0 {
			t.Errorf("%s: %d bytes are still kept", dir, n)
		}
	}
	// The edited document counts until it is read, or the body closed: once,
	// also when several rules went over it.
	r := fieldRule(t, Replace, "a", "2", false)
	p := NewPlan([]*Rule{r, r, r}, http.Header{"Content-Type": {"application/json"}}, false, nil, func(*Rule) {})
	b := p.Wrap(io.NopCloser(strings.NewReader(doc+"}")), "", func() {})
	if _, err := b.Read(make([]byte, 1)); err != nil || jsonKept[Download].Load() < ScanLimit/2 || jsonKept[Download].Load() > ScanLimit {
		t.Errorf("%d bytes are counted: %v", jsonKept[Download].Load(), err)
	}
	if _ = b.Close(); jsonKept[Download].Load() != 0 {
		t.Error("still counted")
	}
}

// Whoever answers in the site's place leaves the body as it is.
func TestEarlyEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r, w := io.Pipe()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for {
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	p := Pace{Delay: 10 * time.Millisecond}
	b, err := p.Early(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the body is still read")
	}
	_ = b.Close()
}
