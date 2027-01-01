package parsed

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/inspect"
)

func shown(b *Body) string {
	var s strings.Builder
	for _, r := range slices.Concat(b.Blocks...) {
		s.WriteString(r.Text)
	}
	return s.String()
}

func marked(b *Body) string {
	var s strings.Builder
	for _, r := range slices.Concat(b.Blocks...) {
		if r.Kind == "" {
			s.WriteString(r.Text)
		} else {
			s.WriteString("‹" + r.Kind + " " + r.Text + "›")
		}
	}
	return s.String()
}

func of(contentType, text string) *Body {
	return Of(inspect.Event{RespHeaders: []string{"content-type: " + contentType}, RespBody: text}).RespBody
}

func TestJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":[1,{"b":null}],"c":{},"d":"x\"y"}`:  "{\n  \"a\": [\n    1,\n    {\n      \"b\": null\n    }\n  ],\n  \"c\": {},\n  \"d\": \"x\\\"y\"\n}",
		"{\"a\":1}\n{\"a\":2}\n":                  "{\n  \"a\": 1\n}\n{\n  \"a\": 2\n}",
		`{"a":"cut he`:                            "{\n  \"a\": \"cut he",
		`"\u4f60\ud83d\ude00\\u4f60\u0022\u202e"`: `"你😀\\u4f60\u0022\u{202e}"`,
		`"\ud83d"`: `"\ud83d"`,
		`]}`:       "\n]\n}",
	} {
		if got := shown(of("application/json", in)); got != want {
			t.Errorf("%s:\n%s\nnot\n%s", in, got, want)
		}
	}
	b := of("text/plain", ` {"a": [true, -1.5, "s"]}`)
	if got := marked(b); b.Format != "JSON" || got != "{\n  ‹key \"a\"›: [\n    ‹word true›,\n    ‹number -1.5›,\n    ‹string \"s\"\n  ›]\n}" {
		t.Errorf("%s %s", b.Format, got)
	}
	if b := of("text/plain", "[not json]"); b.Format != "" || shown(b) != "[not json]" {
		t.Errorf("%+v", b)
	}
}

func TestMarkupAndCode(t *testing.T) {
	for _, c := range []struct{ mt, in, want string }{
		{"text/html; charset=utf-8", `<p class="a" hidden>1 < 2</p><!-- c --><SCRIPT>if (a) "b"</script>`,
			`‹tag <p ›‹key class›=‹string "a" ›‹key hidden›‹tag >›1 < 2‹tag </p>›‹comment <!-- c -->›‹tag <SCRIPT>›‹word if ›(a) ‹string "b"›‹tag </script>›`},
		{"application/rss+xml", `<?xml version="1.0"?><a><![CDATA[<b>]]></a>`,
			`‹tag <?xml ›‹key version›=‹string "1.0"›‹tag ?><a>›‹string <![CDATA[<b>]]>›‹tag </a>›`},
		{"text/javascript", "let a = 'x' // y\nfoo(1)", "‹word let ›a = ‹string 'x' ›‹comment // y\n›‹call foo›(‹number 1›)"},
		{"text/css", "#a{color:#fff;margin:-1px} /* c */ @media", "‹tag #a›{‹key color›:‹number #fff›;‹key margin›:-‹number 1px›} ‹comment /* c */ ›‹word @media›"},
	} {
		b := of(c.mt, c.in)
		if got := marked(b); got != c.want {
			t.Errorf("%s:\n%s\nnot\n%s", c.mt, got, c.want)
		}
		if shown(b) != c.in {
			t.Errorf("%s: the text changed: %q", c.mt, shown(b))
		}
	}
}

func TestExchange(t *testing.T) {
	x := Of(inspect.Event{Path: "/a?q=a+b%26&x", HasContent: true, Done: true, Sent: 3, Recv: 5,
		ReqHeaders: []string{"content-type: application/x-www-form-urlencoded", "cookie: a=1; b=2=3"}, ReqBody: "n=%E4%BD%A0&m=\u202e", ReqCut: true,
		RespHeaders: []string{"content-type: image/png", "cache-control: private, max-age=5"}})
	if !reflect.DeepEqual(x.Query, []Field{{"q", "a b&"}, {"x", ""}}) {
		t.Errorf("%+v", x.Query)
	}
	if h := x.ReqHeaders[1]; h.Name != "Cookie" || h.Value != "a=1; b=2=3" || !reflect.DeepEqual(h.Parts, []Field{{"a", "1"}, {"b", "2=3"}}) {
		t.Errorf("%+v", h)
	}
	if h := x.RespHeaders[1]; !reflect.DeepEqual(h.Parts, []Field{{"private", ""}, {"max-age", "5"}}) {
		t.Errorf("%+v", h)
	}
	if b := x.ReqBody; b.Kind != Form || !b.Cut || !reflect.DeepEqual(b.Fields, []Field{{"n", "你"}, {"m", `\u{202e}`}}) {
		t.Errorf("%+v", b)
	}
	if x.RespBody == nil || x.RespBody.Kind != LeftOut {
		t.Errorf("%+v", x.RespBody)
	}
	// What a body is goes by its first bytes.
	for in, want := range map[string]string{"\x89PNG\r\n\x1a\nxyz": Image, "<html>": LeftOut} {
		if b := Of(inspect.Event{RespImage: []byte(in)}).RespBody; b.Kind != want || (b.Data != nil) != (want == Image) || len(b.Raw) != 1 {
			t.Errorf("%q: %+v", in, b)
		}
	}
	if b := Of(inspect.Event{RespHeaders: []string{"content-type: text/plain; charset=ISO-8859-1"}, RespBody: "caf\xe9"}).RespBody; shown(b) != "café" {
		t.Errorf("%+v", b)
	}
	if x := Of(inspect.Event{}); x.ReqBody != nil || x.RespBody != nil {
		t.Errorf("%+v", x)
	}
}

func TestBounds(t *testing.T) {
	for name, in := range map[string]string{"deep": strings.Repeat("[", 64<<10), "commas": strings.Repeat("[", 100) + strings.Repeat("1,", 32<<10)} {
		b := of("application/json", in)
		if n := len(shown(b)); n > linesMax+256<<10 || len(slices.Concat(b.Blocks...)) > runsMax+1+len(b.Blocks) {
			t.Errorf("%s: %d bytes in %d runs", name, n, len(slices.Concat(b.Blocks...)))
		}
	}
	if f := form(strings.Repeat("a&", fieldsMax+1)); f != nil {
		t.Error("too many fields")
	}
}

func TestBlocks(t *testing.T) {
	for _, in := range []string{strings.Repeat("line\n", 1000), strings.Repeat("你", 10000), strings.Repeat(strings.Repeat("a", 50)+"\n", 300) + "end", "\n", "x"} {
		b := of("text/plain", in)
		if shown(b) != in || strings.Join(b.Raw, "") != in {
			t.Fatalf("%.20q changed", in)
		}
		for i, r := range b.Raw {
			n := strings.Count(r, "\n")
			if len(r) > blockMost || n > blockLines || !utf8.ValidString(r) {
				t.Errorf("%.20q: block %d has %d bytes", in, i, len(r))
			}
			if i < len(b.Raw)-1 && !strings.HasSuffix(r, "\n") && len(r) < blockMost-utf8.UTFMax {
				t.Errorf("%.20q: block %d ends early", in, i)
			}
		}
	}
	// A block may end within a piece, whose colour goes on.
	b := of("application/json", `"`+strings.Repeat("a", 2*blockMost)+`"`)
	if len(b.Blocks) != 3 || b.Blocks[2][0].Kind != "string" {
		t.Errorf("%d blocks", len(b.Blocks))
	}
}

// Whatever comes, only spaces and written out letters are changed.
func FuzzOf(f *testing.F) {
	for _, s := range []string{`{"a":[1,"\ud83d\u`, "<a b='", "<script>`", "/*", "'\\", "<![CDATA[", "#", "<!--", "\xff\x00", "</"} {
		f.Add(s)
	}
	types := []string{"application/json", "text/html", "text/xml", "text/css", "text/javascript", "application/x-www-form-urlencoded", "text/plain"}
	f.Fuzz(func(t *testing.T, s string) {
		for _, mt := range types {
			b := of(mt, s)
			if b == nil {
				continue
			}
			got := shown(b)
			if !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\x1b\u202e") {
				t.Fatalf("%s: %q", mt, got)
			}
			if b.Kind == Text && b.Format != "JSON" && got != strings.TrimPrefix(clean(s), `\u{feff}`) {
				t.Fatalf("%s: %q became %q", mt, s, got)
			}
		}
	})
}

func TestEvents(t *testing.T) {
	b := of("text/event-stream; charset=utf-8", ": hi\nevent: delta\ndata: {\"t\": \"a\\u4f60\", \"n\": -1.5e+3, \"ok\": true}\n\ndata: [DONE]\ndata: {\"cut\": \"of")
	want := "‹comment : hi\n›‹key event›: delta\n‹key data›: {‹key \"t\"›: ‹string \"a你\"›, ‹key \"n\"›: ‹number -1.5e+3›, ‹key \"ok\"›: ‹word true›}\n\n" +
		"‹key data›: [‹word DONE›]\n‹key data›: {‹key \"cut\"›: ‹string \"of›"
	if got := marked(b); got != want || b.Format != "SSE" {
		t.Errorf("%s: %s", b.Format, got)
	}
}
