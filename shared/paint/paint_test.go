package paint

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func marked(format, text string) string {
	var b strings.Builder
	Each(format, text, func(kind, s string) {
		if kind == "" {
			b.WriteString(s)
		} else {
			b.WriteString("‹" + kind + " " + s + "›")
		}
	})
	return b.String()
}

func TestScript(t *testing.T) {
	for in, want := range map[string]string{
		"// @storage\nfunction request(r) { r.n = 0x1F }": "‹comment // @storage›\n‹word function› ‹call request›(r) { r.n = ‹number 0x1F› }",
		`c.names.some(n => n.endsWith("a"))`:              `c.names.‹call some›(n => n.‹call endsWith›(‹string "a"›))`,
		// Where a / divides and where it begins a regular expression.
		`a / b / c`:               `a / b / c`,
		`(a) / 2 / f(1)`:          `(a) / ‹number 2› / ‹call f›(‹number 1›)`,
		`i++ / 2 / 3`:             `i++ / ‹number 2› / ‹number 3›`,
		`x = /["'/]\/"/g.test(s)`: `x = ‹string /["'/]\/"/g›.‹call test›(s)`,
		`if (a) /"/.test(b)`:      `‹word if› (a) ‹string /"/›.‹call test›(b)`,
		`return /'/`:              `‹word return› ‹string /'/›`,
		`this / 2 / 3`:            `‹word this› / ‹number 2› / ‹number 3›`,
		"x = / 2\ny":              "x = / ‹number 2›\ny",
		// Templates hold code, which holds templates.
		"`a${f(`b${1}`, {c: 2})}d` / 2": "‹string `a›${‹call f›(‹string `b›${‹number 1›}‹string `›, {c: ‹number 2›})}‹string d`› / ‹number 2›",
		"`open ${a":                     "‹string `open ›${a",
		// Words that are names here.
		"a.default.of(b) ?? a?.new":           "a.default.‹call of›(b) ?? a?.new",
		"f(...this.x, get(1))":                "‹call f›(...‹word this›.x, ‹call get›(‹number 1›))",
		"1e-5+.5 1_000n 0xe+1":                "‹number 1e-5›+‹number .5› ‹number 1_000n› ‹number 0xe›+‹number 1›",
		"'it\\'s' \"cut\nlet":                 "‹string 'it\\'s'› ‹string \"cut›\n‹word let›",
		"/* a\n */ null /* b":                 "‹comment /* a\n */› ‹word null› ‹comment /* b›",
		"#!/bin/x /*\nlet":                    "‹comment #!/bin/x /*›\n‹word let›",
		"// a\u2028let b // c\rlet d\u2029if": "‹comment // a›\u2028‹word let› b ‹comment // c›\r‹word let› d\u2029‹word if›",
		"})]/2":                               "})]/‹number 2›",
	} {
		if got := marked(JavaScript, in); got != want {
			t.Errorf("%s\n%s\nnot\n%s", in, got, want)
		}
	}
}

func TestOthers(t *testing.T) {
	for _, c := range []struct{ format, in, want string }{
		{JSON, "{\"a\" : [-1.5,\ttrue], \"\\u4f60", "{‹key \"a\"› : [‹number -1.5›,\t‹word true›], ‹string \"\\u4f60›"},
		{HTML, "<p class=a>x<script>if(1)'</script>'<style>a{b:1px}", "‹tag <p› ‹key class›=‹string a›‹tag >›x‹tag <script›‹tag >›‹word if›(‹number 1›)‹string '›‹tag </script›‹tag >›'‹tag <style›‹tag >›a{‹key b›:‹number 1px›}"},
		{CSS, "@media{.a{color:#fff}#b{}/* c", "‹word @media›{.a{‹key color›:‹number #fff›}‹tag #b›{}‹comment /* c›"},
		{Events, "event: a\ndata: {\"b\":1}\n:x", "‹key event›: a\n‹key data›: {‹key \"b\"›:‹number 1›}\n‹comment :x›"},
		{"", "let a", "let a"},
	} {
		if got := marked(c.format, c.in); got != c.want {
			t.Errorf("%s: %s\n%s\nnot\n%s", c.format, c.in, got, c.want)
		}
	}
}

func TestParts(t *testing.T) {
	text := "let 你😀 = '😀' // ä"
	units := utf16.Encode([]rune(text))
	var got []string
	for _, p := range Parts(JavaScript, text, 100) {
		got = append(got, p.Kind+" "+string(utf16.Decode(units[p.Start:p.Start+p.Len])))
	}
	if s := strings.Join(got, "|"); s != "word let|string '😀'|comment // ä" {
		t.Error(s)
	}
	if n := len(Parts(JavaScript, text, 2)); n != 2 {
		t.Error(n)
	}
	if p := Parts(JavaScript, "", 2); p == nil || len(p) != 0 {
		t.Errorf("%#v", p)
	}
}

func TestText(t *testing.T) {
	for _, c := range []struct{ mt, text, format string }{
		{"text/javascript", "let a", JavaScript},
		{"Application/JSON; charset=utf-8", `{"a":`, JSON},
		{"", `{"a":1}`, JSON},
		{"text/plain", "let a", ""},
		{"text/html", "<p>", HTML},
	} {
		if got := Text(c.mt, c.text); got.Format != c.format || got.Parts == nil || (len(got.Parts) > 0) != (c.format != "") {
			t.Errorf("%s: %+v", c.mt, got)
		}
	}
}

func FuzzEach(f *testing.F) {
	f.Add("a`${/[/]/}` '\\\r\n' \u2028 </script> <!-- é\xff\\")
	f.Fuzz(func(t *testing.T, s string) {
		for _, format := range []string{JSON, Events, HTML, XML, JavaScript, CSS, ""} {
			var b strings.Builder
			Each(format, s, func(kind, s string) {
				if s == "" {
					t.Errorf("%s: an empty piece", format)
				}
				b.WriteString(s)
			})
			if b.String() != s {
				t.Errorf("%s: %q became %q", format, s, b.String())
			}
		}
	})
}

// What a site sends cannot make it slow.
func TestTime(t *testing.T) {
	for _, s := range []string{"/[", "=/", "`${", "</", "<script>", "a ", "'\\", "<!-", "{", "(", "\"", "/*", "-", "\u2028"} {
		in := strings.Repeat(s, 256<<10/len(s))
		for _, format := range []string{JSON, Events, HTML, JavaScript, CSS} {
			began := time.Now()
			Each(format, in, func(string, string) {})
			if d := time.Since(began); d > 3*time.Second {
				t.Errorf("%s of %q: %v", format, s, d)
			}
		}
	}
}
