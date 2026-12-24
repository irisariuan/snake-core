package sitelist

import (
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
	const every = "u/url u/headers u/body d/headers d/body"
	for line, want := range map[string]struct{ verb, dirs, text, with, path string }{
		"site:example.com;block":                                                     {"block", "u/url", "^https://", "", ""},
		"example.com/ads/;block # ads;record":                                        {"block", "u/url", "^https://", "", "/ads"},
		"site:https://example.com/%61b/;record":                                      {"record", "u/url", "^https://", "", "/ab"},
		"SITE: example.com ; Block: secret ":                                         {"block", every, "secret", "", ""},
		"site:example.com;record:a;b # c":                                            {"record", every, "a;b # c", "", ""},
		"site:example.com;replace:old text;to:new;to:x":                              {"replace", "d/body", "old text", "new;to:x", ""},
		"site:example.com;replace:old;to:":                                           {"replace", "d/body", "old", "", ""},
		"site:example.com/shop*;part:url;replace:old;to:new":                         {"replace", "u/url", "old", "new", "/shop*"},
		"example.com; In: upload; part:headers ;block:x-id: 1":                       {"block", "u/headers", "x-id: 1", "", ""},
		"site:example.com;in:upload;replace:old;to:new":                              {"replace", "u/body", "old", "new", ""},
		`site:example.com;regex:true;replace:a(\d);to:$1\n\\n\sx`:                    {"replace", "d/body", `a(\d)`, "$1\n\\n x", ""},
		`/^(www\.)?example\.com$/;path:/x;block`:                                     {"block", "u/url", "^https://", "", "/x"},
		"~example/ads;block":                                                         {"block", "u/url", "^https://", "", "/ads"},
		"**.com/a%2Fb/;block":                                                        {"block", "u/url", "^https://", "", "/a/b"},
		"site:~example;app:id:com.example.app;app:children[depth=1]:name:curl;block": {"block", "u/url", "^https://", "", ""},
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
		"site:": errNoSite, "site:;block": errNoSite, ";block": errNoSite, "site:/ads;block": errNoSite, "/ads;block": errNoSite,
		"site:a.test;in:upload": errNoAction, "site:mode:global": errNoAction, "site:mode:global # x": errNoAction, "a.test;path:/x # ;block": errNoAction,
		"site[in=upload]:a.test;block:x": errBrackets, "site:!a.test": errNotFirst, "site:!a.test;block": errNotDo, "!site:a.test;block": errNotDo, "!a.test;record:x": errNotDo, "!site:mode:global;block": errNotDo,
		"site:mode:all;block:x": errMode, "site:a.test;mode:global;block:x": errMode, "site:a.test;block:": errNoText, "site:a.test;replace:": errNoText,
		"site:a.test;replace:x": errTo, "site:a.test;replace": errTo, "site:a.test;in:upload;block": errWholeOpt, "site:a.test;part:url;in:download;block:x": errURLDown,
		"site:a.test;regex:true;block:x*": errEmpty, "site:a.test/a b;block": errPath, "a.test/a%20b;block": errPath, "a.test/*.js;block": errPath, "a.test;path:x;block": errPath,
		"a.test/a;path:/b;block": errTwoPaths, "https://a.test/?id=1;block": errQuery, "a.test/#/x;block": errQuery, "a.test?x;block": errQuery,
		"site:a.test;blok:x": errPart, "site:a.test;drop": errPart, "a.test/ads;blok": errPart, "a.test/ads;block all": errPart, "a.test/ads;block#x": errPart, "a.test/ads; to:x": errPart, "a.test;": errPart,
		"!a.test/x;blok": errPart, "a.test/a;blok:x;block:y": errPart, "a.test;record;block": errAfter, "a.test;block;in:upload": errAfter,
		"a.test:block": errColon, "site:a.test:block": errColon, "a.test:in:upload;block:x": errColon, "!a.test:block": errColon,
		"/ads;block:/x/": errNoSite, "site:\u00a0;block": errNoSite, "site:#x": errNoSite, "a.test/%2A;block": errPath, "a.test/x%2a;block": errPath,
		"site:1.2.3.4;block": errAddress, "site:drop:a.test": errAction, "site:drop:a.test;block": errAction, "!site:*": errAll, "drop[a=b;c=d]:a.test;block": errAction,
	} {
		if _, err := Read(line); err != want {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{"site:a.test;in:up;block:x", "site:a.test;in;block:x", "site:a.test;in:upload;in:upload;block:x",
		"site:a.test;part:x;block:x", "site:a.test;regex:maybe;block:x", "site:a.test;regex:true;block:(", "site:a b;block", "site:a.test;block:" + strings.Repeat("x", 2000)} {
		if l, err := Read(line); err == nil {
			t.Errorf("%.40s was taken: %+v", line, l)
		}
	}
	// What is in a comment is not done.
	for _, line := range []string{"a.test # ads go away;block", "site:a.test # see https://x/y;record:z", "!a.test # x;block"} {
		if l, err := Read(line); err != nil || l.Action != nil || l.Pattern.Value != "a.test" {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
	for line, want := range map[string]string{"a.test;block:x;in:upload": partText, "a.test;record:x;block:y": partText, "a.test;block: # x": hashText, "a.test;replace:x;to:#y": "",
		"a.test:8443;block:x": noPort, "a.test:443": noPort, "nas/x;record": "", "*/x;block": Wide,
		"site:a.test/x": onlyPath, "a.test/x": onlyPath, "!a.test/x": onlyPath, "https://a.test/": "", "site:*;block:x #y": Wide, "a.test;block": wholeSite, "a.test/x;block": "", "a.test;app:name:x;block": oneApp, "site:*": Wide, "site:*;block:x": Wide, "site:a.test;block:x #y": hashText, "site:a.test": "", "!site:a.test": ""} {
		if l, err := Read(line); err != nil || l.Warning != want {
			t.Errorf("%s: %+v %v", line, l, err)
		}
	}
}

func TestActionsOfAList(t *testing.T) {
	d, r, err := Fold([]string{"site:a.test", "!site:b.a.test"})
	if err != nil || len(r) > 0 || strings.Join(d, " ") != "a.test !b.a.test" {
		t.Errorf("%q %q %v", d, r, err)
	}
	lines := []string{"site:a.test/ads;block", "site:mode:global;replace:x;to:y", "site:mode:global;path:/api;block", "!b.a.test"}
	if d, r, err = Fold(lines); err != nil || d != nil || len(r) != 4 {
		t.Fatalf("%q %q %v", d, r, err)
	}
	l := Compile(d, r)
	if !l.Covers("a.test") || l.Covers("b.a.test") || l.Covers("c.test") || len(l.Actions) != 3 {
		t.Errorf("%+v", l)
	}
	if l := Compile(nil, lines[1:3]); l.Any() || l.Covers("a.test") {
		t.Error("mode:global opened a site")
	}
	var rules []*content.Rule
	for _, a := range l.Actions {
		rules = append(rules, a.Rules...)
	}
	for path, want := range map[string]bool{"/ads": true, "/ads/x": true, "/adsx": false, "/api/1": true, "/": false} {
		u, _ := url.Parse("https://a.test" + path)
		if got := content.EditURL(content.Pick(rules, "a.test", path, content.Upload, content.URL), u, "a.test", func(*content.Rule) {}); got != want {
			t.Errorf("%s: blocked %v", path, got)
		}
	}
	if l := Compile(nil, []string{"*", "site:!b.test"}); l.Any() {
		t.Error("an exclusion was lost")
	}
	if d, r, err := Fold([]string{"a.test/ads;blok"}); err == nil {
		t.Errorf("%q %q", d, r)
	}
	many := make([]string, maxActions+1)
	for i := range many {
		many[i] = "a.test;block"
	}
	if _, _, err := Fold(many); err == nil {
		t.Error("too many")
	}
}

func TestComplete(t *testing.T) {
	for line, want := range map[string]string{
		"":                       "site: site:mode:global; **. = ~ re: ! seen.test",
		"site:":                  "**. = ~ re: mode:global; seen.test",
		"site:mo":                "mode:global;",
		"!site:":                 "**. = ~ re: seen.test",
		"si":                     "site: site:mode:global;",
		"site:se":                "seen.test",
		"se":                     "seen.test",
		"site:a.test;":           "in: part: regex: path: app: block block: record record: replace:",
		"site:mode:global;":      "in: part: regex: path: app: block block: record record: replace:",
		"a.test;re":              "regex: record record: replace:",
		"a.test;block":           "block:",
		"site:a.test;in:":        "upload download",
		"a.test;in:up":           "upload",
		"site:a.test;in:upload;": "part: regex: path: app: block block: record record: replace:",
		"site:a.test;replace:x":  "-",
		"a.test;replace:x;":      "to:",
		"a.test;block:":          "-",
		"a.test # x;":            "-",
		"# a;":                   "-",
		"!a.test;":               "-",
	} {
		c := Complete("x.test\n"+line, len("x.test\n"+line), []string{"seen.test"}, true)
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
