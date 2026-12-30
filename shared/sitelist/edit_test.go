package sitelist

import (
	"fmt"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/content"
)

// said is what the rules of a line do, in short.
func said(a *Action) string {
	var out []string
	for _, r := range a.Rules {
		s := r.Direction[:1] + "/" + r.Where + " " + r.Action
		if r.Field != nil {
			s += fmt.Sprintf(" field:%d", len(*r.Field))
		}
		if r.Remove {
			s += " remove"
		}
		if r.Replace != "" {
			s += " " + r.Replace
		}
		if r.Header != nil {
			s += fmt.Sprintf(" %s %s=%s", r.Header.Do, r.Header.Name, r.Header.Value)
		}
		if r.Slow != nil {
			s += fmt.Sprintf(" %v %d", r.Slow.Delay, r.Slow.Rate)
		}
		for _, m := range r.Methods {
			s += " " + m
		}
		for _, x := range r.Statuses {
			s += fmt.Sprintf(" %d-%d", x.From, x.To)
		}
		out = append(out, s)
	}
	return strings.Join(out, "|")
}

func TestEdits(t *testing.T) {
	for line, want := range map[string]struct{ said, warning string }{
		`append:a.test;body:"<b>x; y</b>;to:z"`:                              {"d/body append <b>x; y</b>;to:z", ""},
		`Append [ in=upload ]: a.test/x ;Body: \n&a=1`:                       {"u/body append \n&a=1", ""},
		"append:a.test;field:user.tags;value:new":                            {`d/body append field:2 "new"`, ""},
		`append:a.test;field:$;value:'{"a": 1}'`:                             {`d/body append field:0 {"a": 1}`, ""},
		`replace:a.test;field:user.name;to:"Bob <x>"`:                        {`d/body replace field:2 "Bob <x>"`, ""},
		`replace:a.test;field:n;to:"5"`:                                      {`d/body replace field:1 "5"`, ""},
		`replace:a.test;field:n;to:""`:                                       {`d/body replace field:1 ""`, ""},
		`replace:a.test;field:n;to:"[1, \"a\"]" # why`:                       {`d/body replace field:1 [1, "a"]`, ""},
		`replace:a.test;field:n;to:'{"a":1,}'`:                               {`d/body replace field:1 "{\"a\":1,}"`, noJSONValue},
		`replace:a.test;field:'"a.b"';to:1`:                                  {`d/body replace field:1 1`, ""},
		"replace[in=upload;method=post,put]:a.test;field:n;to:5":             {"u/body replace field:1 5 POST PUT", ""},
		`replace:a.test;field:'"a;to".b';to:null`:                            {"d/body replace field:2 null", ""},
		"remove:a.test;field:ads[*].id":                                      {"d/body replace field:3 remove", ""},
		`header:a.test;set:"User-Agent: Test; x"`:                            {"u/headers header set User-Agent=Test; x", ""},
		`header[in=download]:a.test;add:"Set-Cookie: a=1; Path=/"`:           {"d/headers header add Set-Cookie=a=1; Path=/", ""},
		"header:a.test;delete:Cookie":                                        {"u/headers header delete Cookie=", ""},
		`header[status=404]:a.test;set:"X-A:"`:                               {"d/headers header set X-A= 404-404", ""},
		`header:a.test;set:Access-Control-Allow-Origin\:\ *`:                 {"u/headers header set Access-Control-Allow-Origin=*", answerHeader},
		"slow[delay=2s;speed=50KB]:a.test":                                   {"u/whole slow 2s 50000|d/whole slow 0s 50000", ""},
		"slow[delay=500ms]:a.test":                                           {"u/whole slow 500ms 0", ""},
		"slow[in=download;delay=1s;speed=2Mbit/s]:a.test":                    {"d/whole slow 1s 250000", ""},
		"slow[status=5xx;delay=1s]:a.test # why":                             {"d/whole slow 1s 0 500-599", ""},
		`slow[speed=1.5kbps;app="name:x"]:a.test`:                            {"u/whole slow 0s 187|d/whole slow 0s 187", oneApp},
		"drop[method=POST]:a.test":                                           {"u/url block POST", ""},
		"drop[status=4xx;status=500-503]:a.test":                             {"d/whole block 400-499 500-503", ""},
		"record[status=404]:a.test;text:x":                                   {"d/headers record 404-404|d/body record 404-404", ""},
		`remove:a.test;field:'"a;b"'`:                                        {"d/body replace field:1 remove", ""},
		"replace[status=200,201;method=GET;part=headers]:a.test;text:a;to:b": {"d/headers replace b GET 200-200 201-201", ""},
		"fake[method=GET;status=404]:a.test":                                 {"u/url fake GET", ""},
		`append:a.test;body:"x # y"`:                                         {"d/body append x # y", ""},
		"record[status=101]:a.test;text:x":                                   {"u/message record 101-101|d/headers record 101-101|d/body record 101-101|d/message record 101-101", ""},
		"append[part=message;in=upload]:a.test;body:x":                       {"u/message append x", ""},
		"replace[part=message]:a.test;field:a.b;to:1":                        {"d/message replace field:2 1", ""},
		"remove[part=message;status=101]:a.test;field:a":                     {"d/message replace field:1 remove 101-101", ""},
	} {
		l, err := Read(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		if got := said(l.Action); got != want.said || l.Warning != want.warning || !l.Pattern.Match("a.test") {
			t.Errorf("%s:\n%s %q\n%s %q", line, got, l.Warning, want.said, want.warning)
		}
	}
	for line, want := range map[string]error{
		"append:a.test": errPartAppend, "append:a.test;text:x": errPartAppend, "append:a.test;body:": errNoAdd, "append:a.test;field:a": errNoValue, "append:a.test;field:;value:x": errNoField,
		"append:a.test;body:a b": errNeedQuotes, "append:a.test;body:x # y": errHash, "append:a.test;field:a;value:b;field:c;value:d": errRest, "append:a.test;body:x;to:z": errRest, "replace:a.test;field:a;to:b;in=upload": errRest, `replace:a.test;field:a;to:{"a":1}`: errNeedQuotes, `replace:a.test;field:"a.b".c;to:x`: errQuoteRest,
		"header:a.test;set:User-Agent: Test": errNeedQuotes, "header:a.test;set:A:b": errNeedQuotes, `header:a.test;set:"A: b";add:"C: d"`: errRest,
		"header:a.test": errPartHeader, "header:a.test;X:y": errPartHeader, "header:a.test;set:X": errSetHeader, `header:a.test;set:": y"`: errSetHeader, `header:a.test;delete:"X: y"`: errDelHeader, "header:a.test;delete:": errDelHeader,
		"slow:a.test": errNoPace, "slow[delay=2s]:a.test;text:x": errPartSlow, "slow[delay=2m]:a.test": errDelay, "slow[speed=50]:a.test": errSpeed, "slow[speed=1B]:a.test": errSpeed, "slow[speed=2GB]:a.test": errSpeed,
		"replace:a.test;field:a": errFieldTo, "replace:a.test;field:;to:x": errNoField, "remove:a.test;field:$": errAllGone, `replace:a.test;field:\$;to:x`: content.ErrField, `remove:a.test;field:user\.name`: content.ErrField, "remove:a.test;field:password;field:token": errRest, `remove:a.test;field:"a;b`: errQuoteEnd, "remove[part=headers]:a.test;field:a": errEditPart, "append[part=url]:a.test;body:x": errEditPart, "fake[part=message]:a.test;text:x;body:y": errFakeMessage,
		"drop[part=message;status=404]:a.test;text:x": errMessageStatus, "append[part=message;status=200]:a.test;body:x": errMessageStatus, "remove[regex=true]:a.test;field:a": errFieldOpt,
		"drop:a.test;field:a": errPart, "drop[status=99]:a.test": errStatusIs, "drop[status=5]:a.test": errStatusIs, "drop[status=404-400]:a.test": errStatusIs,
		"drop[status=404;in=upload]:a.test;text:x": errStatusUp, "drop[status=404;part=url]:a.test;text:x": errStatusUp, "append[in=upload;status=200]:a.test;body:x": errStatusUp,
		`drop[method="G T"]:a.test`: errMethod, "!append:a.test;body:x": errNotDo, "header:!a.test;delete:X": errNotDo, "slow[delay=1s]:": errNoSite,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{`header:a.test;set:"Host: b.test"`, "header:a.test;delete:Content-Length", `header:a.test;set:"A b: c"`, "header:a.test;set:\"A: \x01\"", `header:a.test;set:"A: b\nC: d"`, "append[as=text]:a.test;body:x", "slow[part=body;delay=1s]:a.test",
		"header[regex=true]:a.test;delete:X", "header[part=message]:a.test;delete:X", "slow[part=message;delay=1s]:a.test", "append:a.test;field:a..b;value:x", "fake[speed=1KB]:a.test"} {
		if l, err := Read(line); err == nil {
			t.Errorf("%q was taken: %+v", line, l)
		}
	}
	if l := Compile(nil, []string{"append:a.test;body:x", "slow[delay=1s]:*", "header:*;delete:X"}); !l.Covers("a.test") || l.Covers("b.test") || len(l.Actions) != 3 || l.Actions[2].Rules[0].Index != 3 {
		t.Errorf("%+v", l)
	}
	l, _ := Read("drop[status=404]:a.test")
	if r := l.Action.Rules; len(content.Pick(r, content.Request{Host: "a.test", Path: "/"}, content.Download, content.Whole)) != 0 ||
		len(content.Pick(r, content.Request{Host: "a.test", Path: "/", Status: 404}, content.Download, content.Whole)) != 1 {
		t.Error("status")
	}
}

func FuzzRead(f *testing.F) {
	for _, s := range []string{`replace:a.test;field:'a["b"].c';to:x`, `header[status=4xx]:a.test;set:"A: b"`, "slow[delay=1s;speed=1.5Mbit/s]:*", `append:a.test;body:"x\ny"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		_, _ = Read(line)
		Complete(line, len(line), nil, true, nil)
	})
}

func TestExtensionLine(t *testing.T) {
	l, err := Read(`extension[onfail=block;method=GET]:example.com/api;run:Clean_1`)
	if err != nil || len(l.Action.Rules) != 2 {
		t.Fatal(l, err)
	}
	for i, d := range []string{content.Upload, content.Download} {
		r := l.Action.Rules[i]
		if r.Direction != d || r.Action != content.Extension || r.Where != content.Whole || r.Path != "/api" || *r.Run != (content.Run{Name: "Clean_1", Block: true}) {
			t.Errorf("%+v", r)
		}
	}
	for line, d := range map[string]string{"extension[in=upload]:*;run:a": content.Upload, "extension[status=4xx]:a.example;run:a": content.Download} {
		l, err := Read(line)
		if err != nil || len(l.Action.Rules) != 1 || l.Action.Rules[0].Direction != d || !l.Action.Rules[0].Run.Only {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
	for line, why := range map[string]string{
		"extension:Clean":                                 ";run:",
		"extension:example.com":                           ";run:",
		"extension:example.com;run:":                      "name",
		"extension:example.com;run:a b":                   "",
		`extension:example.com;run:"a b"`:                 "only letters",
		"extension:example.com;run:a;run:b":               "nothing goes behind",
		"extension:example.com;text:a":                    ";run:",
		"extension[onfail=pass]:a.example;run:a":          "onfail must be block",
		"extension[part=body]:a.example;run:a":            "only part=message",
		"drop[onfail=block]:a.example":                    "unknown option",
		"extension[in=upload;status=404]:a.example;run:a": "status=",
		"!extension:a.example;run:a":                      "!",
	} {
		if _, err := Read(line); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", line, err)
		}
	}
}
