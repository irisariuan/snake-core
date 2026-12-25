package rules

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func kinds(t *testing.T, l Line, text string) string {
	t.Helper()
	u := []rune(text) // test lines are BMP only, so runes = UTF-16 units
	var b []string
	for _, p := range l.Parts {
		b = append(b, p.Kind+"("+string(u[p.Start:p.Start+p.Len])+")")
	}
	return strings.Join(b, " ")
}

func TestParts(t *testing.T) {
	cases := map[string]string{
		"app:/Applications/Safari.app":               "keyword(app:) path(/Applications/Safari.app)",
		"!app:children:name:Google Chrome*":          "negate(!) keyword(app:) keyword(children:) keyword(name:) name(Google Chrome) wildcard(*)",
		"app:children[depth=3]:/a":                   "keyword(app:) keyword(children) operator([) keyword(depth=) name(3) operator(]) operator(:) path(/a)",
		"app:children[dep":                           "keyword(app:) keyword(children) operator([) keyword(dep)",
		"app:where:/Users/*/Downloads/**":            "keyword(app:) keyword(where:) path(/Users/) wildcard(*) path(/Downloads/) wildcard(**)",
		"app:where:re:^/opt/(a|b)/":                  "keyword(app:) keyword(where:) keyword(re:) regex(^/opt/(a|b)/)",
		"app:pid:4321":                               "keyword(app:) keyword(pid:) number(4321)",
		"app:curl":                                   "keyword(app:) name(curl)",
		"**.video.example # streaming":               "wildcard(**) domain(.video.example) comment( # streaming)",
		"!ads.example.com":                           "negate(!) domain(ads.example.com)",
		"=example.com":                               "operator(=) domain(example.com)",
		"~nflx":                                      "operator(~) domain(nflx)",
		"/^a\\d+\\.example$/":                        "regex(/^a\\d+\\.example$/)",
		"drop:asn:1234":                              "keyword(drop:) keyword(asn:) number(1234)",
		"session[ttl=10m]:example.com":               "keyword(session[ttl=10m]:) domain(example.com)",
		"drop:or:(a.example, ~ads)":                  "keyword(drop:) keyword(or:) operator(() domain(a.example) operator(,) domain( ~ads) operator())",
		"redirect:=a.example;to:b.example # moved":   "keyword(redirect:) operator(=) domain(a.example) operator(;) keyword(to:) domain(b.example) comment( # moved)",
		"Redirect: 192.0.2.1 ; To: [2001:db8::1]":    "keyword(Redirect:) number(192.0.2.1) operator(;) keyword( To:) number([2001:db8::1])",
		"redirect[mode=browser]:a.example;to:b.ex":   "keyword(redirect) operator([) keyword(mode=) name(browser) operator(]) operator(:) domain(a.example) operator(;) keyword(to:) domain(b.ex)",
		"extension:work; is: games # x":              "keyword(extension:) name(work) operator(;) keyword( is:) name( games) comment( # x)",
		"extension[onfail=block]:work":               "keyword(extension) operator([) keyword(onfail=) name(block) operator(]) operator(:) name(work)",
		"extension[onf":                              "keyword(extension) operator([) keyword(onf)",
		"redirect[mode=bro":                          "keyword(redirect) operator([) keyword(mode=) name(bro)",
		"redirect:/a;b/":                             "keyword(redirect:) regex(/a;b/)",
		"app[tag=x]:redirect:cidr:192.0.2.0/24;to:b": "keyword(app) operator([) keyword(tag=) name(x) operator(]) operator(:) keyword(redirect:) keyword(cidr:) number(192.0.2.0/24) operator(;) keyword(to:) domain(b)",
		"drop:not:a.example":                         "keyword(drop:) keyword(not:) domain(a.example)",
		"asn:13335":                                  "keyword(asn:) number(13335)",
		"cidr:203.0.113.0/24 # office":               "keyword(cidr:) number(203.0.113.0/24) comment( # office)",
		"203.0.113.7":                                "number(203.0.113.7)",
		"# just a note":                              "comment(# just a note)",
		"if:a.example;then:route:b.example":          "keyword(if:) domain(a.example) operator(;) keyword(then:) keyword(route:) domain(b.example)",
		"  app:/Applications/Ünïcode.app":            "keyword(app:) path(/Applications/Ünïcode.app)",
	}
	for in, want := range cases {
		r := Check(in, Options{Cursor: -1})
		if got := kinds(t, r.Lines[0], in); got != want {
			t.Errorf("%q:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestUTF16(t *testing.T) {
	// 😀 is two UTF-16 units: the path part after it starts 2 later.
	r := Check("app:/A😀/b", Options{Cursor: -1})
	p := r.Lines[0].Parts[1]
	if p.Start != 4 || p.Len != 6 {
		t.Fatalf("%+v", p)
	}
}

func TestProblems(t *testing.T) {
	text := strings.Join([]string{
		"app:",                      // 1 error
		"app:folder:relative/path",  // 2 error (full path)
		"app:pid:0",                 // 3 error
		"exa mple.com",              // 4 error from match
		"com",                       // 5 error: whole TLD
		"asn:x",                     // 6 error
		"cidr:300.1.1.1",            // 7 error
		"example.com",               // 8 ok
		"Example.com",               // 9 warning duplicate
		"https://shop.example/cart", // 10 warning only the name counts
		"/bad(/",                    // 11 error regex
		"# fine",                    // 12
		"",                          // 13
	}, "\n")
	r := Check(text, Options{Cursor: -1})
	want := map[int]string{1: "E", 2: "E", 3: "E", 4: "E", 5: "E", 6: "E", 7: "E", 9: "W", 10: "W", 11: "E"}
	for _, l := range r.Lines {
		got := ""
		if l.Error != "" {
			got = "E"
		} else if l.Warning != "" {
			got = "W"
		}
		if got != want[l.Line] {
			t.Errorf("line %d: got %q want %q (%s%s)", l.Line, got, want[l.Line], l.Error, l.Warning)
		}
		if got != "" && l.Mark == nil {
			t.Errorf("line %d: no mark", l.Line)
		}
	}
	if r.Errors != 8 || r.Warnings != 2 {
		t.Errorf("counts %d %d", r.Errors, r.Warnings)
	}
	if !strings.Contains(r.Lines[9].Warning, "shop.example") {
		t.Errorf("line 10: %s", r.Lines[9].Warning)
	}
	if !strings.Contains(r.Lines[1].Error, "full path") || strings.HasPrefix(r.Lines[1].Error, "app rule") {
		t.Errorf("line 2: %s", r.Lines[1].Error)
	}
}

func TestModes(t *testing.T) {
	r := Check("example.com\napp:curl", Options{Mode: ModeApps, Cursor: -1})
	if r.Lines[0].Error == "" || r.Lines[1].Error != "" {
		t.Errorf("apps mode: %+v", r.Lines)
	}
	r = Check("example.com\napp:curl", Options{Mode: ModeSites, Cursor: -1})
	if r.Lines[0].Warning != "" || r.Lines[1].Warning == "" {
		t.Errorf("sites mode: %+v", r.Lines)
	}
}

func TestStat(t *testing.T) {
	// This test's own program is surely there, on every system.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := Check("app:"+self+"-not-there\napp:exact:"+self, Options{Cursor: -1, Stat: true})
	if !strings.Contains(r.Lines[0].Warning, "not on this device") || r.Lines[1].Warning != "" {
		t.Errorf("%+v", r.Lines)
	}
}

func texts(c *Completion) []string {
	var out []string
	for _, it := range c.Items {
		out = append(out, it.Text)
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestComplete(t *testing.T) {
	rec := Recent{
		Names: []string{"video.example", "api.shop.example"},
		Apps:  []string{"/Applications/Zen.app/Contents/MacOS/zen", "/usr/bin/curl"},
		IDs:   []string{"app.zen-browser.zen"},
	}
	at := func(text string, mode string) *Completion {
		return Check(text, Options{Mode: mode, Cursor: len([]rune(text)), Recent: rec}).Completion
	}
	c := at("ap", ModeAny)
	if c.Start != 0 || !has(texts(c), "app:") {
		t.Errorf("start: %+v", c)
	}
	c = at("example.com\napp:fo", ModeApps)
	if c.Start != 16 || texts(c)[0] != "folder:" {
		t.Errorf("kind: %+v", c)
	}
	c = at("app:name:z", ModeApps)
	if c.Start != 9 || !has(texts(c), "zen") {
		t.Errorf("name: %+v", c)
	}
	c = at("app:", ModeApps)
	if !has(texts(c), "/Applications/Zen.app") || !has(texts(c), "children:") {
		t.Errorf("after app: %+v", texts(c))
	}
	for in, want := range map[string]string{
		"app:children[":                    "depth=",
		"!app:children[de":                 "depth=",
		"app[tag=x]:children[depth=":       "1]: 2]: 3]:",
		"app:children[depth=1":             "1]:",
		"app:children[depth=12":            "12]:",
		"app:children[depth=0":             "",
		"app:children[depth=2]:fo":         "folder:",
		"app:(children[depth=2":            "2]:",
		"app:children[depth=2]:children[d": "",
	} {
		got := ""
		if c := at(in, ModeAny); c != nil {
			got = strings.Join(texts(c), " ")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	c = at("app:folder:/App", ModeApps)
	if !has(texts(c), "/Applications") {
		t.Errorf("folder: %+v", texts(c))
	}
	c = at("app:id:", ModeApps)
	if !has(texts(c), "app.zen-browser.zen") {
		t.Errorf("id: %+v", texts(c))
	}
	c = at("**.vid", ModeSites)
	if c.Start != 3 || texts(c)[0] != "video.example" {
		t.Errorf("site: %+v", c)
	}
	c = at("!shop", ModeSites)
	if c.Start != 1 || !has(texts(c), "api.shop.example") {
		t.Errorf("contains: %+v", c)
	}
	if c := at("asn:1", ModeSites); c != nil {
		t.Errorf("asn: %+v", c)
	}
	if c := at("# no", ModeSites); c != nil {
		t.Errorf("comment: %+v", c)
	}
	c = at("", ModeApps)
	if got := texts(c); len(got) != 3 || got[0] != "app:" || got[2] != "app[tag=" {
		t.Errorf("empty apps: %v", got)
	}
	// Cursor in the middle of a line: only the text before it counts.
	r := Check("app:na\nexample.com", Options{Mode: ModeAny, Cursor: 6, Recent: rec})
	if r.Completion.Start != 4 || texts(r.Completion)[0] != "name:" {
		t.Errorf("middle: %+v", r.Completion)
	}
}

func TestFromRecords(t *testing.T) {
	type rec struct{ n, a, i string }
	rs := []rec{{"Old.example.", "/a", ""}, {"new.example", "/b", "x"}, {"old.example", "/a", "x"}}
	r := FromRecords(len(rs), func(i int) (string, string, string) { return rs[i].n, rs[i].a, rs[i].i })
	if strings.Join(r.Names, ",") != "old.example,new.example" || strings.Join(r.Apps, ",") != "/a,/b" || len(r.IDs) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestLocal(t *testing.T) {
	for path, want := range map[string]bool{"C:/Program Files/x.exe": true, "//10.0.0.1/s/x": false, "//?/UNC/h/s/x": false, "/??/UNC/h/s": false, "x.exe": false, "": false} {
		if local(path, "windows") != want {
			t.Errorf("%q: %v", path, !want)
		}
	}
	if !local("/usr/bin/curl", "linux") {
		t.Error("a unix path")
	}
}

func TestExcludedAddressLines(t *testing.T) {
	r := Check("!192.0.2.1 # x\n!cidr:192.0.2.0/24\n!2001:db8::1\n!ip:nope\napp:(name:curl):!192.0.2.1", Options{Mode: ModeSites, Cursor: -1})
	for i, l := range r.Lines {
		if (l.Error != "") != (i == 3) || l.Warning != "" || i < 4 && l.Kind != Address {
			t.Errorf("%+v", l)
		}
	}
	if p := r.Lines[1].Parts; len(p) != 3 || p[0].Kind != Negate || p[1].Kind != Keyword || p[1].Len != 5 || p[2].Kind != Number {
		t.Errorf("%+v", p)
	}
}

// Rules this device does not apply as written say so.
func TestNotes(t *testing.T) {
	for line, want := range map[string]string{
		"drop:example.com":                                "",
		"drop[ttl=10m]:example.com":                       "",
		"drop[type=reject]:example.com":                   "",
		"drop[ttl=-1;set=toggle]:example.com":             "",
		"drop[share=kids]:example.com":                    "applies the rule without it",
		"if:a.example;then:drop[type=pretend]:b.example":  "",
		"if:a.example;then:route[share=kids]:b.example":   "applies the rule without it",
		"if:a.example;then:route[share=global]:b.example": "",
		"asn:13335":                                        "",
		"drop:asn:AS13335":                                 "",
		"app:(name:x):asn:13335":                           "",
		"drop[type=pretend]:asn:13335":                     "",
		"drop[type=pretend]:cidr:192.0.2.1":                "",
		"drop[ttl=10m;type=pretend]:https://example.com/x": "only the site's name counts",
		"app:(name:x):drop[type=pretend]:example.com":      "",
		"drop[blockDNS=true]:example.com":                  "",
		"app:(name:x):drop[blockdns=1]:example.com":        "only when this device can tell",
	} {
		r := Check(line+"\n"+line, Options{Mode: ModeSites, Cursor: -1})
		if l := r.Lines[0]; l.Error != "" || (want == "") != (l.Warning == "") || !strings.Contains(l.Warning, want) {
			t.Errorf("%s: %+v", line, l)
		}
		if l := r.Lines[1]; !strings.Contains(l.Warning, "same rule") && !strings.Contains(line, "https") {
			t.Errorf("%s twice: %+v", line, l)
		}
	}
	if l := Check("drop[ttl=x]:example.com", Options{Mode: ModeSites, Cursor: -1}).Lines[0]; l.Error == "" {
		t.Errorf("%+v", l)
	}
}

func TestIfRuleSuggestions(t *testing.T) {
	recent := Recent{Names: []string{"tv.example"}}
	for text, want := range map[string]string{
		"i":                                     "if:",
		"if:":                                   "or:( and:( not: tv.example",
		"if:or:(a.example, t":                   "tv.example",
		"if:a.example;":                         "then:",
		"if:a.example;then:":                    "route: drop: route[ drop[ drop[blockDNS=true]:",
		"if:a.example;then:d":                   "drop: drop[ drop[blockDNS=true]:",
		"if:a.example;then:drop[ttl=5m]:or:":    "(",
		"if:a.example;then:route:b.example;":    "else: finally:",
		"if:a.example;then:route:b.example;f":   "finally:",
		"if:a.example;\nth":                     "then:",
		"if:a.example\nth":                      "then:",
		"if:a.example\nthen:":                   "route: drop: route[ drop[ drop[blockDNS=true]:",
		"if:a.example\nthen:route:b.example\ne": "else: tv.example",
		"if:(a.example,\nt":                     "tv.example",
		"if:a.example;then:route[":              "ttl= onlookup= matchReverseDNS= share=",
		"x.example\nth":                         "",
	} {
		r := Check(text, Options{Cursor: len(text), Recent: recent})
		got := ""
		if r.Completion != nil {
			var l []string
			for _, it := range r.Completion.Items {
				l = append(l, it.Text)
			}
			got = strings.Join(l, " ")
		}
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// The lines of one rule are not compared with each other or others.
func TestIfRuleLines(t *testing.T) {
	r := Check("if:a.example\nthen:route:(\nb.example\n)\nelse:drop:(\nb.example\n)", Options{Cursor: -1})
	if r.Errors+r.Warnings != 0 {
		t.Errorf("%+v", r.Lines)
	}
	if r := Check("route:a.example\nroute:a.example", Options{Cursor: -1}); r.Warnings != 1 {
		t.Errorf("%+v", r.Lines)
	}
}

func TestDropOptionSuggestions(t *testing.T) {
	for text, want := range map[string]string{
		"dr":                    "drop: drop[ drop[blockDNS=true]:",
		"drop[":                 "type= blockDNS= ttl= onlookup= share=",
		"drop[blockdns=1]:t":    "tv.example",
		"drop[type=reject]:=tv": "tv.example",
		"drop:t":                "tv.example",
	} {
		r := Check(text, Options{Mode: ModeSites, Cursor: len(text), Recent: Recent{Names: []string{"tv.example"}}})
		var got []string
		for _, it := range r.Completion.Items {
			got = append(got, it.Text)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	for _, bad := range []string{"drop[blockdns=1]:asn:13335", "drop[blockdns=1]:cidr:192.0.2.0/24", "drop[blockdns=1;ttl=5m]:example.com", "session[blockdns=1]:example.com", "drop[blockdns=x]:example.com"} {
		if l := Check(bad, Options{Mode: ModeSites, Cursor: -1}).Lines[0]; l.Error == "" {
			t.Errorf("%s: no error", bad)
		}
	}
}

// A drop: rule with an expression, on one line and over several.
func TestDropExpression(t *testing.T) {
	check := func(text string) Result { return Check(text, Options{Mode: ModeSites, Cursor: -1}) }
	for _, text := range []string{
		"drop:or:(a.example, b.example)",
		"drop:or:(\na.example,\nb.example # why\n)\ndrop:and:(\na.example,\nb.example\n)",
		"app[tag=x]:drop:or:(a.example, b.example)",
	} {
		if r := check(text); r.Errors+r.Warnings != 0 {
			t.Errorf("%q: %+v", text, r.Lines)
		}
	}
	for text, want := range map[string]struct {
		line      int
		err, warn string
	}{
		"drop:or(a.example, b.example)":                     {0, "missing after or", ""},
		"app[tag=x]:drop:or:(\nasn:5":                       {0, "one line", ""},
		"drop:a.example, b.example":                         {0, "drop:or:(", ""},
		"x.example\ndrop:or:(\na.example b.example\n)":      {1, "expected , or )", ""},
		"or:(a.example, b.example)":                         {0, "route:or:(", ""},
		"drop:or:(a.example\nasn:1\n)":                      {1, "above or below", ""},
		"drop:or:(\na.example\napp[tag=s]:b.com\n)":         {2, "above or below", ""},
		"drop[share=kids]:or:(\na.example,\nb.example\n)":   {0, "", "share="},
		"drop:or:(a.example, cidr:192.0.2.0/24, b.example)": {0, "about names", ""},
	} {
		r := check(text)
		if l := r.Lines[want.line]; !strings.Contains(l.Error, want.err) || !strings.Contains(l.Warning, want.warn) || (l.Error == "") != (want.err == "") || r.Errors+r.Warnings != 1 {
			t.Errorf("%q: %+v", text, r)
		}
	}
	apps := "app[tag=s]:name:foo"
	for _, text := range []string{"app[tag=s]:a.com\ndrop:or:(q.com, b.com)", "app[tag=s]:a.com\ndrop:or:(\nq.com,\nb.com)"} {
		if r := Check(text, Options{Mode: ModeSites, Apps: &apps, Cursor: -1}); r.Warnings != 1 {
			t.Errorf("%q: %+v", text, r)
		}
	}
	for text, want := range map[string]string{
		"drop:":                        "or:( and:( not: a.example",
		"drop[blockdns=1]:o":           "or:(",
		"drop:or:":                     "(",
		"drop:or:(":                    "or:( and:( not: a.example",
		"drop:or:(x.example,\n":        "or:( and:( not: a.example",
		"app[tag=x]:drop:or:(x.y, a.e": "a.example",
		"drop:or:(x.example)":          "",
		"session:o":                    "",
	} {
		c := Check(text, Options{Mode: ModeSites, Cursor: len(text), Recent: Recent{Names: []string{"a.example"}}}).Completion
		if got := strings.Join(texts(c), " "); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// The options in brackets: names, values and the end, and only what the
// rule takes. | is the cursor.
func TestOptionSuggestions(t *testing.T) {
	const all = "type= blockDNS= ttl= onlookup= share="
	for text, want := range map[string]string{
		"rou|":                                   "route: route[",
		"ses|":                                   "session: session[",
		"route[|":                                "ttl= onlookup= matchReverseDNS= share=",
		"Session[ |":                             "ttl= onlookup= share=",
		"DROP[BL|":                               "blockDNS=",
		"drop[type=|":                            "reject pretend",
		"drop[type=p|":                           "pretend",
		"drop[type=pretend|":                     "pretend]: pretend;",
		"drop[type=pretend;|":                    "blockDNS= ttl= onlookup= share=",
		"drop[type=pretend, blockdns=|":          "true false",
		"drop[blockDNS=true|":                    "true]: true;",
		"drop[blockDNS=true;|":                   "type=",
		"drop[blockDNS=true;type=reject|":        "reject]:",
		"drop[ttl=|":                             "10m 1h 24h -1",
		"drop[ttl=10|":                           "10m 10]: 10;",
		"drop[ttl=1|":                            "10m 1h",
		"drop[ttl=5m;|":                          "type= onlookup= share=",
		"drop[ttl=-1;|":                          "type= set= share=",
		"route[ttl=-1;set=|":                     "on off toggle",
		"route[onlookup=true;ttl=|":              "10m 1h 24h",
		"route[matchreversedns=|":                "true false",
		"route[matchReverseDNS=true;|":           "ttl= share=",
		"if:a.example;then:route[match|":         "matchReverseDNS=",
		"session[match|":                         "",
		"drop[matchReverseDNS=|":                 "",
		"route[blockdns=|":                       "",
		"route[type=|":                           "",
		"session[ttl=|":                          "10m 1h 24h",
		"session[share=|":                        "global",
		"drop[nonsense=|":                        "",
		"drop[ttl=x;|":                           "",
		"!drop[|":                                "",
		"x.drop[|":                               "",
		"drop:re:^[|":                            "",
		"x.example # drop[|":                     "",
		"x.example\ndrop[|\ny.example":           all,
		"if:a.example;then:drop[ttl=-1;|":        "type= set= share=",
		"if:a.example\nthen:drop[|":              all,
		"if:a.example;then:\ndrop[|":             all,
		"if:a.example;then:session[|":            "",
		"if:(a.example,\ndrop[|":                 "",
		"if:drop[|":                              "",
		"if:a.example;then:route:b.c\ndrop[|":    all,
		"app[tag=x]:drop[|":                      "type= blockDNS=",
		"app[tag=x]:route[|":                     "",
		"app[tag=x]:if:a.b;then:drop[|":          "",
		"drop[onlookup=|":                        "false true",
		"app[tag=x]:r|":                          "re: redirect:",
		"redir|":                                 "redirect:",
		"redirect:a.example;|":                   "to:",
		"redirect:a.example; t|":                 "to:",
		"redirect:a.example;to:|":                "",
		"redirect:a.example;to:b;|":              "",
		"redirect:a.example|":                    "",
		"app[tag=x]:redirect:a.example;|":        "to:",
		"redirect[|":                             "",
		"app:(name:x):drop[type=pretend|":        "pretend]: pretend;",
		"drop[|]:asn:13335":                      "type=",
		"drop[|]:CIDR:192.0.2.0/24":              "type=",
		"drop[|]:example.com":                    all,
		"drop[|;ttl=5m]:example.com":             "type= onlookup= share=",
		"drop[type=|]:example.com":               "reject pretend",
		"drop[type=reject|]:example.com":         "reject;",
		"drop[type=re|ject]:example.com":         "",
		"drop[ttl=🐍;|":                           "",
		"# 🐍\ndrop[type=|":                       "reject pretend",
		"drop[type=pretend]:|":                   "or:( and:( not:",
		"route[ttl=10m]:|":                       "or:( and:( not:",
		"if:a.example;then:route[ttl=10m]:a.b;|": "else: finally:",
	} {
		at := strings.IndexByte(text, '|')
		before := text[:at]
		c := Check(before+text[at+1:], Options{Mode: ModeSites, Cursor: u16(before)}).Completion
		got := ""
		if c != nil {
			got = strings.Join(texts(c), " ")
		}
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
		if c != nil && len(c.Items) > 0 && (c.Start > c.End || c.End != u16(before)) {
			t.Errorf("%q: %+v", text, c)
		}
	}
	// On a phone apps and sites are in one box.
	if c := Check("app[tag=x]:/x\ndrop[ty", Options{Cursor: 21}).Completion; strings.Join(texts(c), "") != "type=" || c.Start != 19 {
		t.Errorf("%+v", c)
	}
}

func TestNoSuggestions(t *testing.T) {
	for _, mode := range []string{ModeApps, ModeSites, ModeAny} {
		if c := Check("asn:1", Options{Mode: mode, Cursor: 5}).Completion; c != nil {
			t.Errorf("%q: %+v", mode, c)
		}
	}
}

func TestGluedRoute(t *testing.T) {
	r := Check("x.example\nroute:or:(\na.example\nlocalhost\n)", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.Warnings != 1 || !strings.Contains(r.Lines[1].Warning, "top-level") {
		t.Errorf("%+v", r)
	}
	// Its first line stands in an earlier rule too.
	r = Check("route:or:(\nq.example\nr.example\n)\nroute:or:(\nb.example\nlocalhost\n)", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.Warnings != 1 || !strings.Contains(r.Lines[4].Warning, "top-level") {
		t.Errorf("%+v", r)
	}
	r = Check("drop[share=kids]:or:(\na.example\n)\ndrop[share=kids]:or:(\nb.example\n)", Options{Mode: ModeSites, Cursor: -1})
	if r.Warnings != 2 || !strings.Contains(r.Lines[3].Warning, "share=") {
		t.Errorf("%+v", r)
	}
}

func TestSeveralWildcards(t *testing.T) {
	r := Check("*.ok.example\ndrop:*.a.example, *.b.example\napp[tag=x]:*.a.example, *.b.example\n~a", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.Warnings != 2 || !strings.Contains(r.Lines[1].Warning, "need or:") || r.Lines[2].Warning == "" {
		t.Errorf("%+v", r)
	}
	r = Check("drop:or:(\n*.a.example, *.b.example,\n*.c.example\n)\nroute:or:(*.a.example, b.example)\ndrop[share=kids]:*.a.example, *.b.example", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.Warnings != 1 || !strings.Contains(r.Lines[5].Warning, "need or:") {
		t.Errorf("%+v", r)
	}
	l, err := ReadList("a.example\nb.example\ndrop:*.a.example, *.b.example\n*.c.example\napp:(x):drop:*.a.example, *.b.example")
	if err != nil || len(l.List.Domains) != 3 || l.LeftOutCount != 2 {
		t.Errorf("%+v %v", l, err)
	}
}

// Addresses and apps are taken out of the site rules: inside a rule over
// several lines they would silently become rules of their own.
func TestAddressInsideRule(t *testing.T) {
	for _, text := range []string{
		"route:or:(\na.example\n%s\n)",
		"if:a.example;\n%s\nthen:route:b.example",
		"drop:or:(\na.example\n%s\n)",
	} {
		for _, line := range []string{"asn:5", "cidr:192.0.2.0/24", "192.0.2.1"} {
			i := strings.Count(text[:strings.Index(text, "%s")], "\n")
			r := Check(strings.Replace(text, "%s", line, 1), Options{Mode: ModeSites, Cursor: -1})
			if !strings.Contains(r.Lines[i].Error, "above or below") {
				t.Errorf("%q in %q: %+v", line, text, r)
			}
		}
		if r := Check(strings.Replace(text, "%s", "# why", 1), Options{Mode: ModeSites, Cursor: -1}); r.Errors != 0 {
			t.Errorf("a comment in %q: %+v", text, r)
		}
	}
}

// A computer's Snake Server knows devices by name: share= takes them, and
// says so when there is none of that name.
func TestShareWithDevice(t *testing.T) {
	devices := &config.Server{Devices: []config.ServerDevice{{Name: "Anna’s iPad"}, {Name: "居間のテレビ"}, {Name: "phone"}, {Name: "📺 Sofa & TV"}},
		Gateway: config.Gateway{On: true, Devices: []config.GatewayDevice{{Name: "box", Address: "192.168.1.9"}}}}
	for _, c := range []struct {
		line   string
		server *config.Server
		want   string
	}{
		{"drop[share=Phone]:example.com", devices, ""},
		{"drop[share=anna’s ipad]:example.com", devices, ""},
		{"if:a.example;then:route[share=居間のテレビ]:b.example", devices, ""},
		{"drop[share=192.168.1.23]:example.com", devices, ""},
		{"drop[share=192.168.1.9]:example.com", devices, "names no device"},
		{"drop[share=📺 Sofa & TV]:example.com", devices, ""},
		{"drop[share=リビング・テレビ]:example.com", &config.Server{Devices: []config.ServerDevice{{Name: "リビング・テレビ"}}}, ""},
		{"drop[share=phone;share=kids]:example.com", devices, "names no device"},
		{"drop[share=phone]:example.com", &config.Server{}, "names no device"},
		{"drop[share=phone]:example.com", nil, "works on routers and computers only"},
	} {
		o := Options{Mode: ModeSites, Cursor: -1}
		if c.server != nil {
			o.Knows = c.server.Knows
		}
		l := Check(c.line, o).Lines[0]
		if l.Error != "" || (c.want == "") != (l.Warning == "") || !strings.Contains(l.Warning, c.want) {
			t.Errorf("%s: %+v", c.line, l)
		}
	}
	var got []string
	text := "drop[share="
	for _, it := range Check(text, Options{Mode: ModeSites, Cursor: u16(text), Devices: []string{"Anna’s iPad", "a;b", "Global", "phone"}}).Completion.Items {
		got = append(got, it.Text)
	}
	if want := []string{"global", "Anna’s iPad", "phone"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}
