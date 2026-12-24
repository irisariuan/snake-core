package sitelist

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
)

func TestValues(t *testing.T) {
	for raw, want := range map[string]string{
		`secret`: "secret", `"a b"`: "a b", `'a "b": 1'`: `a "b": 1`, `"it's"`: "it's", `it's`: "it's", `"a\"b\\"`: `a"b\`, `'it\'s'`: "it's",
		`a\ b\:c\;d\"`: `a b:c;d"`, `"a\nb\tc\rd"`: "a\nb\tc\rd", `a\nb`: "a\nb", `\\n`: `\n`, `""`: "", `#a`: "#a", `a=b`: "a=b", `\"a\"`: `"a"`,
	} {
		if got, err := Unquote(raw, false); err != nil || got != want {
			t.Errorf("%s: %q %v", raw, got, err)
		}
	}
	for raw, want := range map[string]error{
		`a b`: errNeedQuotes, `a:b`: errNeedQuotes, `a"b"`: errNeedQuotes, "a\u00a0b": errNeedQuotes, `a\\ b`: errNeedQuotes,
		`"a`: errQuoteEnd, `"a\"`: errQuoteEnd, `"`: errQuoteEnd, `"a" b`: errQuoteRest, `"a""b"`: errQuoteRest, `“a b”`: errCurly,
		`a\d`: errEscape, `"a\s"`: errEscape, `a\`: errLast, `"\1"`: errEscape,
	} {
		if _, err := Unquote(raw, false); err != want {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for raw, want := range map[string]string{`"a \d\" (?:b)"`: `a \d" (?:b)`, `'a "\d\' \"'`: `a "\d' \"`, `"a\\\\\"b"`: `a\\\\"b`, `a\d+\:`: `a\d+\:`} {
		if got, err := Unquote(raw, true); err != nil || got != want {
			t.Errorf("%s: %q %v", raw, got, err)
		}
	}
}

func FuzzQuote(f *testing.F) {
	for _, s := range []string{"", "a", `a b`, `"`, `\`, "'a", "a\n", `a;to:b`, "x #y", "“a", "]", "\u00a0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := Quote(s)
		if got, err := Unquote(q, false); err != nil || got != s {
			t.Fatalf("%q: %s: %q %v", s, q, got, err)
		}
		line := "x;to:" + q
		if end := valueEnd(line+"; y", 5, len(line)+3); end != len(line) {
			t.Fatalf("%q ends at %d of %d", line, end, len(line))
		}
	})
}

func TestQuotedLines(t *testing.T) {
	for line, want := range map[string]error{
		"drop:a.test;text:a b": errNeedQuotes, "drop:a.test;text:id: 1": errNeedQuotes, "replace:a.test;text:x;to:a b": errNeedQuotes, `drop:a.test;text:"a`: errQuoteEnd,
		"drop[app=name:x]:a.test": errNeedQuotes, "drop[app=My App]:a.test": errNeedQuotes, `drop[app="x]:a.test`: errQuoteEnd, `drop[app="x;in=upload`: errQuoteEnd, `drop[app="x"`: errBrackets, `drop[app=`: errBrackets,
		`drop:a.test;text:"a"b`: errQuoteRest, "drop:a.test;text:a # b": errHash, "drop:a.test;text:x;": errRest, "drop:a.test;text:x;in:upload": errRest, "drop:a.test;text:x;in=upload": errRest,
		"replace:a.test;text:x;to:y;to:z": errRest, "replace:a.test;text:x;regex=true;to:y": errRest, `replace:a.test;text:x;to:""`: errTo, "remove:a.test;text:x;to:y": errRest,
		`drop:a.test;x:"a;text:b"`: errPart, `replace[regex=true]:a.test;text:x;to:\1`: errEscape,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	l, err := Read(`drop[app="/Applications/My App;1].app";in=upload]:a.test;text:"a;b"`)
	if err != nil || !slices.Equal(l.Action.Apps, []string{"/Applications/My App;1].app"}) || l.Action.Rules[0].Pattern != "a;b" || len(l.Action.Rules) != 4 {
		t.Errorf("%+v %v", l, err)
	}
}

func TestBackslashAtTheEnd(t *testing.T) {
	for _, line := range []string{`drop:a.test;text:a\ `, `drop:a.test;text:a\ ;`, `drop[regex=true]:a.test;text:a\`} {
		if _, err := Read(line); err != errLast && err != errRest {
			t.Errorf("%q: %v", line, err)
		}
	}
	if l, err := Read(`replace[regex=true]:a.test;text:(a);to:\$1$1`); err != nil || l.Action.Rules[0].Replace != "$$1$1" {
		t.Errorf("%+v %v", l, err)
	}
}

// A saved line from before the quotation marks keeps its meaning.
func TestUpgrade(t *testing.T) {
	for line, want := range map[string]string{
		"a.test": "", "!b.test": "", "# a: b": "", "drop:a.test/x # why: y": "", "drop:a.test;text:x": "", "drop:a.test;blok x": "", "drop:a.test;text:": "", "replace:a.test;text:a b": "", "a b": "",
		"replace:a.test;text:red;to: #fff":                           `replace:a.test;text:red;to: "#fff"`,
		`replace:a.test;text:on;to:"off"`:                            `replace:a.test;text:on;to:"\"off\""`,
		`drop:a.test;text:\/api\/ # x`:                               `drop:a.test;text:"\\/api\\/ # x"`,
		`drop[app=folder:C:\Games\;in=upload]:a.test;text:x`:         `drop[app="folder:C:\\Games\\";in=upload]:a.test;text:x`,
		`drop[app='n]:a.test`:                                        `drop[app="'n"]:a.test`,
		"drop:a.test;text:a b":                                       `drop:a.test;text:"a b"`,
		"  record:a.test ;text: a;b # c ":                            `  record:a.test ;text: "a;b # c" `,
		"replace:a.test;text:old text;to:new;to:x":                   `replace:a.test;text:"old text";to:"new;to:x"`,
		`remove:a.test;text:"ads":true`:                              `remove:a.test;text:"\"ads\":true"`,
		`drop:a.test;text:C\dir`:                                     `drop:a.test;text:"C\\dir"`,
		"drop[in=upload;app=name:curl]:a.test;text:x y":              `drop[in=upload;app="name:curl"]:a.test;text:"x y"`,
		`replace[regex=true]:a.test;text:"a"\s(?:\d);to:$1\n \\n\sx`: `replace[regex=true]:a.test;text:'"a"\s(?:\d)';to:"$1\n \\n x"`,
		"drop:a.test;text:x;in:upload":                               `drop:a.test;text:"x;in:upload"`,
	} {
		if want == "" {
			want = line
		}
		if got := Upgrade(line); got != want {
			t.Errorf("%s: %s, want %s", line, got, want)
		}
	}
	l, err := Read(Upgrade(`replace[regex=true]:a.test;text:a (\d);to:$1\n\\n\sx \q`))
	if err != nil || l.Action.Rules[0].Pattern != `a (\d)` || l.Action.Rules[0].Replace != "$1\n\\n x \\q" {
		t.Errorf("%+v %v", l, err)
	}
}

func TestUpgradeQuotedPattern(t *testing.T) {
	l, err := Read(Upgrade(`drop[regex=true]:a.test;text:\Qa"b (c\E\d`))
	if err != nil {
		t.Fatal(err)
	}
	re, err := content.Regexp(l.Action.Rules[0].Pattern, true)
	if err != nil || !re.MatchString(`xa"b (c1`) || re.MatchString(`a\"b (c1`) {
		t.Errorf("%s %v", l.Action.Rules[0].Pattern, err)
	}
}

func TestUpgradeKeepsPatterns(t *testing.T) {
	for _, v := range []string{strings.Repeat(`"id":\d+,`, 113), `\pL \Qa`, `xa+\Q\E?"'`, `x{\Q2\E}"'`, `\Q{"note":"it's",` + strings.Repeat(`"k":[1.5],`, 90) + `}\E`, `C:\\Quelle\\\pL+`, `a "b\"c`, `'a' \d`} {
		l, err := Read(Upgrade("drop[regex=true]:a.test;text:" + v))
		if err != nil || l.Action.Rules[0].Pattern != v {
			t.Errorf("%.40s: %+v %v", v, l, err)
		}
	}
}

func TestUpgradeWithoutQ(t *testing.T) {
	for v, match := range map[string]string{`\Q{\"a\":"it's"}\E\d+`: `{\"a\":"it's"}12`, `\Q;\`: `;\`, `x\Qa.b` + "'\"": `xa.b'"`, `\Q` + strings.Repeat("a", 1021) + `\`: strings.Repeat("a", 1021) + `\`} {
		l, err := Read(Upgrade("drop[regex=true]:a.test;text:" + v))
		if err != nil {
			t.Errorf("%.40s: %v", v, err)
		} else if re, err := content.Regexp(l.Action.Rules[0].Pattern, true); err != nil || re.FindString(match) != match {
			t.Errorf("%.40s: %s %v", v, l.Action.Rules[0].Pattern, err)
		}
	}
	if l := `drop[regex=true]:a.test;text:abc\`; Upgrade(l) != l {
		t.Error(Upgrade(l))
	}
}

func TestManyEquals(t *testing.T) {
	start := time.Now()
	Cut("drop[" + strings.Repeat("=", 1<<20))
	if d := time.Since(start); d > 2*time.Second {
		t.Error(d)
	}
}
