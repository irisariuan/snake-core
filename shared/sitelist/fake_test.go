package sitelist

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestFake(t *testing.T) {
	for line, want := range map[string]struct {
		status           int
		typ, body, path  string
		dirs, text, warn string
	}{
		"fake:a.test":             {200, "", "", "", "u/url", "^https?://", wholeFake},
		`fake:a.test;body:"Hi x"`: {200, "text/plain; charset=utf-8", "Hi x", "", "u/url", "^https?://", wholeFake},
		`Fake [ Status = 404 ] : a.test/api/ ; Body: '{"a;b":"c # d;text:x"}' `:     {404, "application/json", `{"a;b":"c # d;text:x"}`, "/api", "u/url", "^https?://", ""},
		"fake:a.test/x # why;body:no":                                               {200, "", "", "/x", "u/url", "^https?://", ""},
		`fake:a.test/x;body:"yes" # why;body:no`:                                    {200, "text/plain; charset=utf-8", "yes", "/x", "u/url", "^https?://", ""},
		`fake:a.test;text:id=1;body:"one;body:two"`:                                 {200, "text/plain; charset=utf-8", "one;body:two", "", "u/url u/headers u/body", "id=1", ""},
		`fake[part=headers]:a.test;text:"x-a: 1"`:                                   {200, "", "", "", "u/headers", "x-a: 1", ""},
		`fake:a.test;text:"a;status=404";body:b`:                                    {200, "text/plain; charset=utf-8", "b", "", "u/url u/headers u/body", "a;status=404", ""},
		`fake[regex=true]:a.test;text:"a \"\d";body:"\\d"`:                          {200, "text/plain; charset=utf-8", `\d`, "", "u/url u/headers u/body", `a "\d`, ""},
		`fake:a.test/;body:"<html>\n\\n"`:                                           {200, "text/html; charset=utf-8", "<html>\n\\n", "", "u/url", "^https?://", wholeFake},
		`fake:a.test/x;body:a\ b\:c`:                                                {200, "text/plain; charset=utf-8", "a b:c", "/x", "u/url", "^https?://", ""},
		`fake:a.test/x;body:""`:                                                     {200, "", "", "/x", "u/url", "^https?://", ""},
		`fake[as=base64]:a.test/x;body:iVBORw0KGgo=`:                                {200, "image/png", "\x89PNG\r\n\x1a\n", "/x", "u/url", "^https?://", ""},
		`fake[status=302]:a.test/x`:                                                 {302, "", "", "/x", "u/url", "^https?://", noLocation},
		`fake[status=302;header="Location: https://b.test/a"]:a.test/x`:             {302, "", "", "/x", "u/url", "^https?://", ""},
		`fake[type=application/json]:a.test/x;body:{a}`:                             {200, "application/json", "{a}", "/x", "u/url", "^https?://", noJSON},
		`fake:a.test/x;body:'{"a":"\n"}'`:                                           {200, "text/plain; charset=utf-8", "{\"a\":\"\n\"}", "/x", "u/url", "^https?://", noJSON},
		`fake[type="text/plain; charset=\"x]\"" ; delay=1.5s]:a.test/x;body:é`:      {200, `text/plain; charset="x]"`, "é", "/x", "u/url", "^https?://", ""},
		`fake[method="get, post";method=PUT;app="name:x"]:a.test/x`:                 {200, "", "", "/x", "u/url", "^https?://", oneApp},
		`fake[header="Set-Cookie: a=1";header='set-cookie: b=[2]']:a.test/x;body:b`: {200, "text/plain; charset=utf-8", "b", "/x", "u/url", "^https?://", ""},
	} {
		l, err := Read(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		r := l.Action.Rules[0]
		if f := r.Fake; f == nil || r.Action != "fake" || f.Status != want.status || f.Header.Get("Content-Type") != want.typ || string(f.Body) != want.body ||
			r.Path != want.path || dirs(l.Action) != want.dirs || r.Pattern != want.text || f.Always != (want.text == "^https?://") || l.Warning != want.warn {
			t.Errorf("%s: %s %q %+v %+v", line, dirs(l.Action), l.Warning, r, r.Fake)
		}
	}
	l, _ := Read(`fake[method="get, post";method=PUT;delay=1.5s;header="Set-Cookie: a=1";header="set-cookie: b=[2]"]:a.test`)
	if f := l.Action.Rules[0].Fake; f.Delay != 1500*time.Millisecond || !reflect.DeepEqual(l.Action.Rules[0].Methods, []string{"GET", "POST", "PUT"}) || !reflect.DeepEqual(f.Header["Set-Cookie"], []string{"a=1", "b=[2]"}) {
		t.Errorf("%+v", f)
	}
	for line, want := range map[string]error{
		"fake:": errNoSite, "fake:;body:x": errNoSite, "!fake:a.test": errNotDo, "fake:!a.test": errNotDo, "fake:a.test;x": errPartFake, "fake:a.test;to:x": errPartFake,
		"fake[in=upload]:a.test;text:x": errFakeIn, "fake[part=body]:a.test;body:x": errWholeOpt, "fake:a.test;text:;body:x": errNoText,
		"fake[status=99]:a.test": errStatus, "fake[status=101]:a.test": errStatus, "fake[status=x]:a.test": errStatus, "fake[status=600]:a.test": errStatus,
		"fake[delay=2]:a.test": errDelay, "fake[delay=2m]:a.test": errDelay, "fake[delay=-1s]:a.test": errDelay, `fake[method="G T"]:a.test`: errMethod,
		"fake[header=x]:a.test": errHeader, `fake[header="X: a"b]:a.test`: errQuoteRest, "fake[header=X: a]:a.test": errNeedQuotes, "fake[as=escaped]:a.test": errAs,
		"fake:a.test;body:a b": errNeedQuotes, `fake:a.test;body:{"a":1}`: errNeedQuotes, `fake:a.test;body:"a`: errQuoteEnd, `fake:a.test;body:\d`: errEscape, "fake:a.test;body:a # b": errHash, "fake:a.test;body: # b": errHash, "fake:a.test;text:x;body: # b": errHash,
		"fake:a.test;body:a;text:b": errRest, "fake:a.test;body:a;body:b": errRest, "fake:a.test;text:a;x;body:b": errPartFake, "fake:a.test;text:a;x": errPartFake, "fake:a.test;x;body:b": errPartFake,
		`fake[regex=true]:a.test;text:a;body:\s`: errEscape, `fake[header="X: a]:a.test`: errQuoteEnd, "fake[as=x]:a.test": errAs, "fake[as=base64]:a.test;body:%": errBase64,
		"fake[status=204]:a.test;body:x": errNoBody, `fake[type=a/b;header="content-type: b/c"]:a.test`: errTypeTwice, "fake[status=404:a.test": errBrackets,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{`fake[header="Content-Length: 1"]:a.test`, `fake[header="A b: 1"]:a.test`, "fake[header=\"A: \x01\"]:a.test", "fake[vars=1]:a.test", "fake[status=200;status=404]:a.test",
		"fake[to=x]:a.test", "drop[type=a/b]:a.test", "fake[type=a/b;type=a/c]:a.test"} {
		if l, err := Read(line); err == nil {
			t.Errorf("%q was taken: %+v", line, l)
		}
	}
	// It opens its site, and * none.
	if l := Compile(nil, []string{"fake:a.test/x", "fake:*;body:x"}); !l.Covers("a.test") || l.Covers("b.test") || len(l.Actions) != 2 {
		t.Errorf("%+v", l)
	}
}

func TestFakeForm(t *testing.T) {
	for _, f := range []Fake{
		{Site: "a.test", Status: 200},
		{Site: "*", Status: 404, Body: `{"a": "x\ny"}`},
		{Site: "=a.test/api*", Status: 503, Methods: []string{"GET", "POST"}, Text: "id=1; a", Part: "url", Apps: []string{"children[depth=1]:name:curl"}, DelayMS: 1500},
		{Site: "~word", Status: 200, Type: "text/html; charset=utf-8", Headers: []Header{{"Set-Cookie", `a="1;2"; Path=/`}, {"X-A", `\"[`}, {"Set-Cookie", "b=1"}, {"X-Empty", ""}}, Body: " <p>\r\n\tfoo\\n </p>  \n ", Vars: true},
		{Site: "a.test", Status: 200, Text: `^x\d`, Regex: true, Body: "iVBORw0KGgo=", Binary: true},
		{Site: "a.test", Status: 200, Body: ";text:x # y ;body:z"},
		{Site: "a.test", Status: 200, Body: "   "},
		{Site: "a.test", Status: 200, Text: " a\nb;body:c", Body: "a\u00a0'\"\\\""},
		{Site: "a.test", Status: 200, Text: "x", Comment: `why "not"`},
		{Site: "a.test", Status: 200, Text: `x\d`, Regex: true, Comment: "why"},
		{Site: "a.test", Status: 200, Body: "x", Comment: "why # not"},
		{Site: "a.test", Status: 200, Text: `^{"a":\s"it's"`, Regex: true},
		{Site: "a.test", Status: 200, Body: "iVBORw0KGgo=", Binary: true, Comment: "why"},
	} {
		line, err := f.Line()
		if err != nil {
			t.Errorf("%+v: %v", f, err)
			continue
		}
		if g, ok := ReadFake(line); !ok || !reflect.DeepEqual(f, g) {
			t.Errorf("%s:\n%+v\n%+v", line, f, g)
		}
	}
	for _, f := range []Fake{
		{}, {Site: "a.test;body:x"}, {Site: "a.test # x"}, {Site: "a.test\nb.test"}, {Site: "a.test", Text: "a\nb", Regex: true},
		{Site: "a.test", Headers: []Header{{"A: b", "c"}}}, {Site: "a.test", Headers: []Header{{"A", "b\r\nC: d"}}}, {Site: "a.test", Status: 204, Body: "x"}, {Site: "a.test", Type: "a\nb"},
		{Site: "a.test", Body: "a\x00b\n", Binary: true}, {Site: "x]:a.test"}, {Site: "a.test", Apps: []string{""}},
	} {
		if line, err := f.Line(); err == nil {
			t.Errorf("%+v was written: %q", f, line)
		}
	}
	f, ok := ReadFake("fake:a.test/x  # for  the test")
	if !ok || f.Comment != "for the test" {
		t.Errorf("%+v", f)
	}
	f.Status, f.Type = 404, "  "
	if line, err := f.Line(); err != nil || line != "fake[status=404]:a.test/x # for the test" {
		t.Error(line, err)
	}
	for body, want := range map[string]string{"x": `"x"`, `{"a":1}`: `'{"a":1}'`, `it's "x"`: `"it's \"x\""`} {
		f.Body = body
		if line, err := f.Line(); err != nil || line != "fake[status=404]:a.test/x;body:"+want+" # for the test" {
			t.Error(line, err)
		}
	}
	line, err := Fake{Site: "a.test", Text: `a"b`, Regex: true}.Line()
	if g, ok := ReadFake(line); err != nil || !ok || g.Text != `a"b` {
		t.Error(line, err, g)
	}
	line, err = Fake{Site: "a.test", Text: `\Qid="7"\E`, Regex: true}.Line()
	if l, err2 := Read(line); err != nil || err2 != nil || !regexp.MustCompile(l.Action.Rules[0].Pattern).MatchString(`x id="7"`) {
		t.Error(line, err, err2)
	}
	if line, err = (Fake{Site: "a.test", Text: `a\"b`, Regex: true, Comment: "why"}).Line(); err != nil {
		t.Error(line, err)
	}
	if _, ok := ReadFake("drop:a.test"); ok {
		t.Error("another line")
	}
}

func FuzzFake(f *testing.F) {
	f.Add(`fake[header="A: \"";regex=true]:a.test;text:'x"\d';body:"\n" # y`)
	f.Fuzz(func(t *testing.T, line string) {
		Complete(line, len(line), nil, true, nil)
		if strings.ContainsAny(line, "\r\n") {
			return
		}
		a, ok := ReadFake(line)
		if !ok {
			return
		}
		again, err := a.Line()
		if err != nil {
			return // such as a site with its comment behind
		}
		b, ok := ReadFake(again)
		if a.Regex && ok { // see TestFakeForm
			if b.Text != a.Text && !strings.Contains(a.Text, `"`) {
				t.Errorf("%q %q", a.Text, b.Text)
			}
			a.Text = b.Text
		}
		if !ok || !reflect.DeepEqual(a, b) {
			t.Errorf("%q %q:\n%+v\n%+v", line, again, a, b)
		}
	})
}
