package sitelist

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/content"
)

func dirs(a *Action) string {
	var out []string
	for _, r := range a.Rules {
		out = append(out, r.Direction[:1]+"/"+r.Where)
	}
	return strings.Join(out, " ")
}

func TestActions(t *testing.T) {
	const every = "u/url u/headers u/body u/message d/headers d/body d/message"
	for line, want := range map[string]struct{ verb, dirs, text, with, path string }{
		"drop:example.com":                                                          {"block", "u/url", "^https?://", "", ""},
		"drop:example.com/ads/ # ads;text:x":                                        {"block", "u/url", "^https?://", "", "/ads"},
		"record:https://example.com/%61b/":                                          {"record", "u/url", "^https?://", "", "/ab"},
		"DROP : example.com ; Text: secret ":                                        {"block", every, "secret", "", ""},
		`record:example.com;text:"a;b # c" # why`:                                   {"record", every, "a;b # c", "", ""},
		`replace:example.com;text:"old text";to:'new;to:"x"'`:                       {"replace", "d/body", "old text", `new;to:"x"`, ""},
		"remove:example.com;text:old":                                               {"replace", "d/body", "old", "", ""},
		"replace[part=url]:example.com/shop*;text:old;to:new":                       {"replace", "u/url", "old", "new", "/shop*"},
		`drop [ In = upload ; part="headers";]: example.com ; text : "x-id: 1"`:     {"block", "u/headers", "x-id: 1", "", ""},
		"replace[in=upload]:example.com;text:old;to:new":                            {"replace", "u/body", "old", "new", ""},
		`replace[regex=true]:example.com;text:a(\d);to:$1\n\\n\sx`:                  {"replace", "d/body", `a(\d)`, "$1\n\\n x", ""},
		`drop:/^(www\.)?example\.com$/`:                                             {"block", "u/url", "^https?://", "", ""},
		"drop:~example/ads":                                                         {"block", "u/url", "^https?://", "", "/ads"},
		"drop:**.com/a%2Fb/":                                                        {"block", "u/url", "^https?://", "", "/a/b"},
		`drop[app="id:com.example.app";app="children[depth=1]:name:curl"]:~example`: {"block", "u/url", "^https?://", "", ""},
		"replace[part=message]:example.com;text:old;to:new":                         {"replace", "d/message", "old", "new", ""},
		"drop[part=Message]:example.com/ws;text:x":                                  {"block", "u/message d/message", "x", "", "/ws"},
	} {
		l, err := Read(line)
		if err != nil || l.Action == nil || l.Action.Global || !l.Pattern.Match("example.com") {
			t.Errorf("%s: %+v %v", line, l, err)
			continue
		}
		r := l.Action.Rules[0]
		if r.Action != want.verb || dirs(l.Action) != want.dirs || r.Pattern != want.text || r.Replace != want.with || r.Path != want.path || !r.Covers("example.com") || r.Covers("other.test") {
			t.Errorf("%s: %s %+v", line, dirs(l.Action), r)
		}
	}
	for line, want := range map[string]error{
		"drop:": errNoSite, "record:": errNoSite, "drop:;text:x": errNoSite, ";text:x": errNoSite, "drop:/ads": errNoSite, "drop[in=upload]:": errNoSite,
		"drop:/ads;text:/x/": errNoSite, "drop:\u00a0": errNoSite, "drop:#x": errNoSite,
		"drop": errWord, "block": errWord, "nas": errWord, "drop:block": errWord, "drop[in=upload]": errBrackets,
		"drop[in=upload:a.test;text:x": errBrackets, "drop[in=upload]a.test;text:x": errBrackets,
		"a.test;text:x": errNoVerb, "a.test;drop": errNoVerb, "a.test/ads;drop": errNoVerb, "a.test;": errNoVerb, "!a.test/x;blok": errNoVerb,
		"drop:https://!b.test": errNotDo, "record:https://! a.test/x;text:y": errNotDo, "https://!b.test": errNotFirst, "!https://!b.test": errNotFirst, "drop:**.": errNoName, "**.": errNoName, "drop:https://**./x": errNoName, "!*.": errNoName,
		"!re:^bank\\.test$/": errNever, "!re:bank:443": errNever, `drop:re:^a\.test$/ads`: errNever, "!drop:a.test": errNotDo, "drop:!a.test": errNotDo, "! record:a.test;text:x": errNotDo, "!drop:*": errNotDo, "drop:\u00a0!b.test;text:x": errNotDo,
		"replace:a.test": errNoText, "remove:a.test": errNoText, "drop:a.test;text:": errNoText, "replace:a.test;text:;to:y": errNoText, "replace:*": errNoText,
		"replace:a.test;text:x": errTo, "replace:a.test;text:x;to:": errTo, "replace:a.test;to:y;text:x": errPartTo, "replace:a.test;to:y": errPartTo,
		"drop:a.test;": errPart, "drop:a.test;text": errPart, "drop:a.test;secret": errPart, "drop:a.test;in:upload;text:x": errPart, "drop:a.test;drop": errPart, "remove:a.test;to:x;text:y": errPart, "drop:a.test;text#x": errPart,
		"drop[in=upload]:a.test": errWholeOpt, "record[regex=true]:*": errWholeOpt, "drop[part=url;in=download]:a.test;text:x": errURLDown,
		"drop[regex=true]:a.test;text:x*": errEmpty,
		"drop:a.test/a b":                 errPath, "drop:a.test/a%20b": errPath, "drop:a.test/***/b": errPath, "drop:a.test/%FF/*/b": errPath, "drop:a.test/%2A": errPath, "drop:a.test/x%2a": errPath,
		"drop:(a.test/x|b.test)": errGroupPath, "(a.test/x|b.test)": errGroupPath, "drop:(https://a.test|b.test)/x": errGroupPath,
		"drop:https://a.test/?id=1": errQuery, "drop:a.test/#/x": errQuery, "drop:a.test?x": errQuery,
		"a.test:block": errColon, "a.test:": errColon, "site:a.test": errColon, "block:a.test": errColon, "!=wss://b.test": errColon, "!=ftp://b.test/": errColon, "!**.wss://b.test": errColon, "!=https:/b.test": errColon,
		"!=https://https://b.test": errColon, "drop:=wss://b.test": errColon, "!=https:": errColon, "drop:a.test:block": errColon, "!a.test:block": errColon,
		"drop:1.2.3.4": errAddress, "drop:drop:a.test": errAction, "drop:session:a.test": errAction, "redirect[a=b;c=d]:a.test;to:b.test": errAction, "!*": errAll,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{"drop[in=up]:a.test;text:x", "drop[in]:a.test;text:x", "drop[in=upload;in=upload]:a.test;text:x", "drop[type=pretend]:a.test", "drop[blockDNS=true]:a.test",
		"drop[part=x]:a.test;text:x", "drop[regex=maybe]:a.test;text:x", "drop[regex=true]:a.test;text:(", "drop:a b", "drop:(a.test,b.test)", "drop:=*", "drop:a.test;text:" + strings.Repeat("x", 2000)} {
		if l, err := Read(line); err == nil {
			t.Errorf("%.40s was taken: %+v", line, l)
		}
	}
	// What is in a comment is not done.
	for _, line := range []string{"a.test # drop:x;text:y", "!a.test # x;text:y", "# drop:a.test"} {
		if l, err := Read(line); err != nil || l.Action != nil || !l.Blank && l.Pattern.Value != "a.test" {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
	for line, want := range map[string]string{"replace:a.test;text:x;to:#y": "", `drop:a.test;text:"x" # y`: "",
		"drop:a.test:8443;text:x": noPort, "=https://a.test": "", "!=https://a.test/x": onlyPath, "=http://a.test:443": noPort, "a.test:*": noPort, "a.test:443": noPort,
		"=nas": "", "record:=nas/x": "", "drop:*/x": "", "drop:*": "", "drop:* /ads": "", "record:*\t/;text:x": "", "replace:**\u00a0/;text:a;to:b": Wide, "drop:https:// */x": "", `re:^(?:[^/:]+\.)?a\.test$`: "", `re:^[[:alpha:]]+\.a\.test$`: "", "drop:\u00a0*": "", "drop:https://*/x": "", "drop:**;text:x": Wide, "drop:**/a/b": Wide, "drop:(a.test|b.test)/abc": "", "(*a*|b.test)": oneWord, "(a.test|b.test)": "", "drop:**.com": Wide,
		"a.test/x": onlyPath, "!a.test/x": onlyPath, "https://a.test/": "", "drop:a.test": wholeSite, "record:a.test": "", "drop:a.test/x": "", `drop[app="name:x"]:a.test`: oneApp, `drop[app="name:x"]:*`: "", "*": "",
	} {
		if l, err := Read(line); err != nil || l.Warning != want {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
}

func TestExpressionsForNoName(t *testing.T) {
	for _, re := range []string{`^a\.test(:\d+)?$`, `^a\.test(\/.*)?$`, `^(https?://)?a\.test$`, `^a\.test$|^a\.test:443$`, `a\.test($|/|:)`, `[^\]/]+\.test`, `[\w\]:]+\.test`, `a\.test/{0}`, `a\.test:?`, `a\.test/*$`, `(?i:a)\.test`, `(?P<n>a)\.test`, `[/-9a]\.test`} {
		for _, line := range []string{"!re:" + re, "re:" + re, "!/" + re + "/"} {
			if l, err := Read(line); err != nil || !l.Pattern.Match("a.test") {
				t.Errorf("%s: %+v %v", line, l, err)
			}
		}
	}
	for _, re := range []string{`^https://a\.test`, `a:443`, `\Qa/b\E`, `a[/]b`, `a\x2fb`, `(a/)+`, `a/|b:`, `(?i)a/{2}`} {
		if _, err := Read("!re:" + re); err != errNever {
			t.Errorf("%s: %v", re, err)
		}
	}
}

func TestActionsOfAList(t *testing.T) {
	d, r, err := Fold([]string{"a.test", "!b.a.test"})
	if err != nil || len(r) > 0 || strings.Join(d, " ") != "a.test !b.a.test" {
		t.Errorf("%q %q %v", d, r, err)
	}
	lines := []string{"drop:a.test/ads", "replace:*;text:x;to:y", "drop:*/api", "!b.a.test"}
	if d, r, err = Fold(lines); err != nil || d != nil || len(r) != 4 {
		t.Fatalf("%q %q %v", d, r, err)
	}
	l := Compile(d, r)
	if !l.Covers("a.test") || l.Covers("b.a.test") || l.Covers("c.test") || len(l.Actions) != 3 {
		t.Errorf("%+v", l)
	}
	if l := Compile(nil, lines[1:3]); l.Any() || l.Covers("a.test") {
		t.Error("* behind a command opened a site")
	}
	for _, line := range []string{"drop:* /ads", "record:*\t/;text:x", "drop:https:// *", "record[in=upload]:* /x;text:y", "drop:*"} {
		if l := Compile(nil, []string{line}); l.Any() || len(l.Actions) != 1 {
			t.Errorf("%q opened a site", line)
		}
	}
	for _, line := range []string{"drop:https://!b.test;blok", "https://!b.test;x", "https://!b..test", "https://!re:(", "drop:=!b.test", "drop:https://!b.test"} {
		if Compile(nil, []string{"**", line}).Any() {
			t.Errorf("%q: the exclusion was lost", line)
		}
	}
	var rules []*content.Rule
	for _, a := range l.Actions {
		rules = append(rules, a.Rules...)
	}
	for path, want := range map[string]bool{"/ads": true, "/ads/x": true, "/adsx": false, "/api/1": true, "/": false} {
		u, _ := url.Parse("https://a.test" + path)
		if _, got := content.EditURL(content.Pick(rules, content.Request{Host: "a.test", Path: path, Method: "GET"}, content.Upload, content.URL), u, "a.test", func(*content.Rule) {}); got != want {
			t.Errorf("%s: blocked %v", path, got)
		}
	}
	if l := Compile(nil, []string{"**", "drop:\u00a0!b.test;blok"}); l.Any() || Compile(nil, []string{"**", "drop:!b.test"}).Any() {
		t.Error("an exclusion was lost")
	}
	if d, r, err := Fold([]string{"drop:a.test/ads;blok"}); err == nil {
		t.Errorf("%q %q", d, r)
	}
	many := make([]string, maxActions+1)
	for i := range many {
		many[i] = "drop:a.test"
	}
	if _, _, err := Fold(many); err == nil {
		t.Error("too many")
	}
}

func TestComplete(t *testing.T) {
	for line, want := range map[string]string{
		"":                               "drop: record: replace: remove: append: header: rewrite: slow: extension: fake: **. = ~ re: ! * ** seen.test",
		"drop:":                          "**. = ~ re: * ** seen.test",
		"drop[in=upload]:":               "**. = ~ re: * ** seen.test",
		"!drop:":                         "-",
		"re":                             "record: replace: remove: rewrite: re:",
		"drop:!":                         "-",
		"=na":                            "nas",
		"na":                             "",
		"dr":                             "drop:",
		"se":                             "seen.test",
		"drop:se":                        "seen.test",
		"drop[in=upload]:se":             "seen.test",
		"drop:a.test;":                   "text:",
		"drop:*;":                        "text:",
		"replace:a.test;":                "text: field:",
		"replace:a.test;field:a;":        "to:",
		"append:a.test;":                 "body: field:",
		"append:a.test;body:x;":          "-",
		`append:a.test;field:'"a;b"';`:   "value:",
		"header:a.test;":                 "set: add: delete:",
		`header:a.test;set:"A: b;`:       "-",
		`header:a.test;set:"A: b";`:      "-",
		"slow:a.test;":                   "",
		"slow[":                          "in= method= status= param= reqheader= respheader= delay= speed= app=",
		"header[":                        "in= method= status= param= reqheader= respheader= app=",
		"append[":                        "in= part= method= status= param= reqheader= respheader= app=",
		"drop[status=4":                  "4xx 404",
		"drop[type=":                     "",
		"replace:a.test;te":              "text:",
		"a.test;":                        "-",
		"drop[":                          "in= part= regex= method= status= param= reqheader= respheader= app=",
		"drop[p":                         "part= param=",
		"drop[in=":                       "upload download",
		"drop[in=up":                     "upload",
		"drop[in=upload;":                "part= regex= method= status= param= reqheader= respheader= app=",
		"drop[in=upload; re":             "regex= reqheader= respheader=",
		"replace:a.test;text:x":          "-",
		"replace:a.test;text:x;":         "to:",
		`replace:a.test;text:"x;`:        "-",
		`replace:a.test;text:"x;";`:      "to:",
		`drop[app="a;b`:                  "",
		`drop[app="a;b";p`:               "part= param=",
		"drop:a.test;text:x;":            "-",
		"drop:a.test # x;":               "-",
		"# a;":                           "-",
		"!drop:a.test;":                  "-",
		"!drop[":                         "-",
		"drop[in=upload];":               "-",
		"drop[app=c[depth=1;":            "-",
		"drop[in=upload]:a.test;":        "text:",
		"fake:a.test;":                   "text: body:",
		"extension:a.test;":              "run:",
		"extension:a.test;run:cl":        "Clean",
		"extension[":                     "in= part= method= status= param= reqheader= respheader= onfail= app=",
		"extension[part=":                "message",
		"extension[onfail=":              "block",
		"fake:a.test;b":                  "body:",
		"fake:a.test;text:x;":            "body:",
		`fake:a.test;text:"x;`:           "-",
		"fake:a.test;body:x;":            "-",
		"fake:a.test;text:x;body:y;":     "-",
		"fake[":                          "status= type= header= method= delay= param= reqheader= vars= as= part= regex= app=",
		"fake[status=40":                 "400 401 403 404",
		`fake[header="A: b";status=404;`: "type= header= method= delay= param= reqheader= vars= as= part= regex= app=",
		"append[part=":                   "body message",
		"replace[part=":                  "url headers body message",
		"fake[part=":                     "url headers body",
		`drop[app="a]b";p`:               "part= param=",
	} {
		c := Complete("x.test\n"+line, len("x.test\n"+line), []string{"seen.test", "nas"}, true, []string{"Clean"})
		got := "-"
		if c != nil {
			got = ""
			for _, it := range c.Items {
				got += " " + it.Text
			}
			got = strings.TrimSpace(got)
		}
		if got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

func TestPathStarsMost(t *testing.T) {
	if _, err := Read("drop:example.com" + strings.Repeat("/**/a", pathStars)); err != nil {
		t.Error(err)
	}
	if _, err := Read("drop:example.com" + strings.Repeat("/*/a", pathStars+1)); err != errPathStars {
		t.Error(err)
	}
}

func TestGroupCost(t *testing.T) {
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf("site%03d.example.com", i)
	}
	if c := Cost("drop:("+strings.Join(names, "|")+")/ads", 1e6); c > 5000 {
		t.Error("100 plain names cost", c)
	}
	if c := Cost("drop:("+strings.Join(names, "|")+")/a/*/b", 1e6); c > 5000 {
		t.Error("100 plain names with a path cost", c)
	}
	if c := Cost("(*."+strings.Join(names, "|*.")+")", 1e6); c < 10_000 {
		t.Error("100 patterns cost only", c)
	}
}
