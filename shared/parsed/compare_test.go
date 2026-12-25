package parsed

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// way is b, made of a by the edits.
func way(t *testing.T, a, b []string) []edit {
	t.Helper()
	edits := diff(a, b, false, false)
	var got []string
	at, bt := 0, 0
	for _, e := range edits {
		if e.A0 < at || e.B0 < bt || e.A0-at != e.B0-bt {
			t.Fatalf("%.200v", edits)
		}
		got = append(append(got, a[at:e.A0]...), b[e.B0:e.B1]...)
		at, bt = e.A1, e.B1
	}
	if got = append(got, a[at:]...); !slices.Equal(got, b) {
		t.Fatalf("%.200v to %.200v gave %.200v by %.200v", a, b, got, edits)
	}
	return edits
}

func TestDiff(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		list := func() (out []string) {
			for range r.IntN(12) {
				out = append(out, string(rune('a'+r.IntN(4))))
			}
			return out
		}
		way(t, list(), list())
	}
	// With too many differences the rest is one.
	many := func(s string) (out []string) {
		for i := range 5000 {
			if out = append(out, "line "+strconv.Itoa(i)); i%5 == 0 {
				out = append(out, s+strconv.Itoa(i))
			}
		}
		return out
	}
	if e := way(t, many("a"), many("b")); len(e) < 100 || len(e) > compareSteps {
		t.Error(len(e))
	}
	if e := way(t, slices.Repeat([]string{"a"}, 5000), slices.Repeat([]string{"b"}, 4000)); len(e) != 1 {
		t.Error(len(e))
	}
}

// Of a long page only the start is kept, and a rule that makes it shorter has
// more of it in the start that was passed on.
func TestCompareStarts(t *testing.T) {
	page := func(ad string) string {
		var b strings.Builder
		for i := range 3000 {
			if b.WriteString("line " + strconv.Itoa(i) + " of the page, the same on both sides\n"); i%15 == 0 {
				b.WriteString("<ad>" + ad + "</ad>\n")
			}
		}
		return b.String()[:64<<10]
	}
	long, short := inspect.Side{Body: page("buy this " + strings.Repeat("now ", 20)), State: inspect.BodyCut}, inspect.Side{Body: page(""), State: inspect.BodyCut}
	for _, c := range [][2]inspect.Side{{long, short}, {short, long}} {
		got := Compare("answer", c[0], c[1])
		n := 0
		for _, l := range got[0].Lines {
			if l.Kind != "old" && l.Kind != "new" {
				continue
			}
			n++
			if text := l.Pieces[0].Text; !strings.HasPrefix(text, "<ad") {
				t.Fatalf("%s: %+v", l.Kind, l.Pieces)
			}
		}
		if n < 100 || !got[0].Cut {
			t.Error(n)
		}
	}
	// What was put behind a whole body is new, however long.
	got := Compare("answer", inspect.Side{Body: "a\nb"}, inspect.Side{Body: "a\nb\nc\nd", State: inspect.BodyCut})
	if s := draw(got[0]); s != " a\n b\n+[c]\n+[d]\n" {
		t.Error(s)
	}
}

func TestPretty(t *testing.T) {
	for _, s := range []string{`{"a":[1,2.5e3,{"b":null}],"c":{},"d":[ ], "e" : "x\\\" {[,:" }`, " [ { } , true ]\n", `[]`, `[[[]]]`} {
		var b bytes.Buffer
		_ = json.Indent(&b, []byte(strings.TrimSpace(s)), "", "  ")
		if got, ok := pretty(s); !ok || got != b.String() {
			t.Errorf("%s: %s", s, got)
		}
	}
	// Nested deep it would be some hundred megabytes.
	deep := strings.Repeat("[", 5000) + `"ad"` + strings.Repeat(",1", 20000) + strings.Repeat("]", 5000)
	if _, ok := pretty(deep); ok {
		t.Error("it was laid out")
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := Compare("answer", inspect.Side{Body: deep}, inspect.Side{Body: strings.Replace(deep, "ad", "ok", 1)})
	runtime.ReadMemStats(&after)
	if len(got) != 1 || after.TotalAlloc-before.TotalAlloc > 64<<20 {
		t.Errorf("%d bytes for %d", after.TotalAlloc-before.TotalAlloc, len(got))
	}
	for _, s := range []string{`{"a":`, `[1,]`, `{`, `["a`} {
		if _, ok := pretty(s); ok {
			t.Error(s)
		}
	}
}

func draw(c Change) string {
	var b strings.Builder
	for _, l := range c.Lines {
		b.WriteString(map[string]string{"": " ", "old": "-", "new": "+", "skip": "~", "more": "?"}[l.Kind])
		for _, p := range l.Pieces {
			if p.Changed {
				b.WriteString("[" + p.Text + "]")
			} else {
				b.WriteString(p.Text)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		came, went inspect.Side
		want       string
	}{
		{inspect.Side{Body: `{"ok":true,"user":{"name":"Ann","age":5}}`}, inspect.Side{Body: `{"ok":true,"user":{"name":"Bob","age":5}}`},
			" {\n   \"ok\": true,\n   \"user\": {\n-    \"name\": \"[Ann]\",\n+    \"name\": \"[Bob]\",\n     \"age\": 5\n   }\n }\n"},
		{inspect.Side{Body: "a\nb\n"}, inspect.Side{Body: "a\nb\nc\n"}, " a\n b\n+[c]\n \n"},
		{inspect.Side{Headers: []string{"a: 1", "b: 2"}}, inspect.Side{Headers: []string{"a: 1", "b: 3"}}, " a: 1\n-b: [2]\n+b: [3]\n"},
		{inspect.Side{Status: 200}, inspect.Side{Status: 404}, "-[200]\n+[404]\n"},
		{inspect.Side{Body: "1\n2\n3\n4\n5\n6"}, inspect.Side{Body: "1\n2\n3\n4\n5\n7"}, "~\n 4\n 5\n-[6]\n+[7]\n"},
		{inspect.Side{Body: "a b c d", State: inspect.BodyCut}, inspect.Side{Body: "a longer b c", State: inspect.BodyCut}, "-a b c d\n+a [longer ]b c\n"},
		// Of a body that goes on, the ends of both starts are not compared.
		{inspect.Side{Body: "old\nx\ny\nz", State: inspect.BodyCut}, inspect.Side{Body: "newer\nx\ny", State: inspect.BodyCut}, "-[old]\n+[newer]\n x\n y\n z\n"},
		{inspect.Side{Body: "x\u202e"}, inspect.Side{}, "-[x\\u{202e}]\n"},
		{inspect.Side{Body: "same"}, inspect.Side{Body: "same"}, ""},
		{inspect.Side{State: inspect.BodyMissing}, inspect.Side{Body: "same"}, ""},
	} {
		got := ""
		for _, p := range Compare("answer", c.came, c.went) {
			got += draw(p)
		}
		if got != c.want {
			t.Errorf("%+v:\n%s\nwant\n%s", c.came, got, c.want)
		}
	}
	// A long line shows only what is around the change.
	long := strings.Repeat("word ", 5000)
	got := Compare("answer", inspect.Side{Body: long + "a " + long}, inspect.Side{Body: long + "b " + long})
	if s := draw(got[0]); len(s) > 400 || !strings.Contains(s, "[a]") || !strings.Contains(s, "[b]") {
		t.Error(s)
	}
}

// Where the two starts end is chance: also in lines that are the same.
func TestCompareStartsByChance(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 300 {
		var came, went strings.Builder
		for i := range 600 {
			line := []string{"", "  ", "  <a href=" + strconv.Itoa(r.IntN(40)) + ">", "text " + strconv.Itoa(i)}[r.IntN(4)] + "\n"
			came.WriteString(line)
			went.WriteString(line)
			if i < 200 && r.IntN(20) == 0 {
				came.WriteString("AD " + strconv.Itoa(i) + "\n")
			}
		}
		most := 2500 + r.IntN(200)
		a, b := came.String()[:most], went.String()[:most]
		for _, c := range Compare("answer", inspect.Side{Body: a, State: inspect.BodyCut}, inspect.Side{Body: b, State: inspect.BodyCut}) {
			for _, l := range c.Lines {
				if text := draw(Change{Lines: []Line{l}}); l.Kind == "new" || l.Kind == "old" && !strings.HasPrefix(text, "-[AD") {
					t.Fatalf("%s\n%q\n%q", draw(c), a[len(a)-50:], b[len(b)-50:])
				}
			}
		}
	}
}

// A body of many small changes is not told word by word to its end.
func TestCompareManyPieces(t *testing.T) {
	a := strings.Repeat(strings.Repeat(". ", 300)+"\n", 400)
	n := 0
	for _, l := range Compare("answer", inspect.Side{Body: a}, inspect.Side{Body: strings.ReplaceAll(a, ". ", ", ")})[0].Lines {
		n += len(l.Pieces)
	}
	if n > 6*compareEdits {
		t.Error(n)
	}
}
