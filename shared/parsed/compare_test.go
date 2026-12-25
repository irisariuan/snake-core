package parsed

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/inspect"
)

func TestDiff(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		list := func() (out []string) {
			for range r.IntN(12) {
				out = append(out, string(rune('a'+r.IntN(4))))
			}
			return out
		}
		a, b := list(), list()
		var got []string
		at, bt := 0, 0
		for _, e := range diff(a, b) {
			if e.A0 < at || e.B0 < bt || e.A0-at != e.B0-bt {
				t.Fatalf("%v %v: %v", a, b, diff(a, b))
			}
			got = append(append(got, a[at:e.A0]...), b[e.B0:e.B1]...)
			at, bt = e.A1, e.B1
		}
		if got = append(got, a[at:]...); !slices.Equal(got, b) {
			t.Fatalf("%v to %v gave %v by %v", a, b, got, diff(a, b))
		}
	}
	// Too many differences are one.
	many := func(s string) (out []string) {
		for i := range 5000 {
			out = append(out, s+strings.Repeat("x", i%7)+string(rune('a'+i%26)))
		}
		return out
	}
	if e := diff(many("a"), many("b")); len(e) != 1 {
		t.Fatal(len(e))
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
