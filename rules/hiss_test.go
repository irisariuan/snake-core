package rules

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-hiss/suggest"
)

func TestCheckHiss(t *testing.T) {
	text := "@rules 2\n# 𝄞 ads\nconst ads = ads.example or track.example\n\n$ads and port == 443 -> drop   # no\n**, a.example -> dorp\r\nif app(\"curl\") {\n  b.example\n}\nc.example and extension(\"x\") == \"y\" -> drop\nd.example and network(\"Work\")\ne.example and app(name: \"a\", pid: 0)\nf.example and"
	o := Options{Mode: ModeSites, Cursor: -1, Extensions: []string{"z"}, Networks: []string{"Home"}, NoApps: true}
	res := Check(text, o)
	raw := strings.Split(text, "\n")
	if len(res.Lines) != len(raw) {
		t.Fatal(len(res.Lines), "lines")
	}
	is := map[string]string{}
	for i, ln := range res.Lines {
		u, end := utf16.Encode([]rune(raw[i])), 0
		for _, p := range ln.Parts {
			if p.Start < end || p.Start+p.Len > len(u) || p.Len == 0 {
				t.Fatalf("line %d: %+v", i+1, ln.Parts)
			}
			end = p.Start + p.Len
			is[string(utf16.Decode(u[p.Start:end]))] = p.Kind
		}
		if m := ln.Mark; m != nil && (m.Len == 0 || m.Start+m.Len > len(u)) || (m != nil) != (ln.Error+ln.Warning != "") {
			t.Errorf("line %d: mark %+v", i+1, m)
		}
	}
	for word, kind := range map[string]string{"# 𝄞 ads": Comment, "const": Keyword, "$ads": Variable, "ads.example": Domain, "port": Fact, "443": Number, "drop": Action, "**": Wildcard, "->": Operator, "@rules 2": Keyword} {
		if is[word] != kind {
			t.Errorf("%s is %q, want %q", word, is[word], kind)
		}
	}
	for n, want := range map[int]string{6: "dorp", 8: "!cannot tell", 10: "!no extension", 11: "!no saved router", 12: "process id", 13: ""} {
		ln := res.Lines[n-1]
		got := ln.Error
		if strings.HasPrefix(want, "!") {
			got, want = ln.Warning, want[1:]
		}
		if got == "" || !strings.Contains(got, want) {
			t.Errorf("line %d: %+v", n, ln)
		}
	}
	if res.Errors != 3 || res.Warnings != 3 {
		t.Error(res.Errors, res.Warnings)
	}
	if k := []string{res.Lines[1].Kind, res.Lines[3].Kind, res.Lines[4].Kind}; !slices.Equal(k, []string{Note, Blank, Rule}) {
		t.Error(k)
	}
	if r := Check("@rules 2\n@rules 2\na.example", o); r.Errors != 1 || r.Lines[1].Error == "" {
		t.Error(r)
	}
	for _, s := range []string{"@rules 2", "\ufeff\n @rules 2 \n", "@rules 2\n\"", "@rules 2\na.example ->", "@rules 2\n{\n\n", "@rules 2\n)", "@rules 2\nif a.example {\n"} {
		for c := -1; c <= len(s)+1; c++ {
			o.Cursor = c
			Check(s, o)
			o.Mode = ModeIntercept
			Check(s, o)
			o.Mode = ModeSites
		}
	}
	// The place behind 𝄞 is counted as the apps count.
	text = "@rules 2\n# 𝄞\na.example -> dr"
	o.Cursor = len(utf16.Encode([]rune(text)))
	c := Check(text, o).Completion
	if c == nil || c.End != o.Cursor || !slices.ContainsFunc(c.Items, func(i Item) bool { return i.Text == "drop" || strings.HasPrefix(i.Text, "drop") }) {
		t.Errorf("%+v", c)
	}
}

func TestConvert(t *testing.T) {
	c, err := Convert(ToConvert{Apps: []string{"name:curl"}, Text: "example.com\ndrop:ads.example\nasn:13335\n# note", Mode: ModeAny, AllTraffic: true})
	if err != nil || !slices.Equal(c.Apps, []string{"name:curl"}) || c.Lost != 0 || !config.IsHiss(strings.Split(c.Text, "\n")) || strings.Contains(c.Text, "curl") {
		t.Errorf("%+v %v", c, err)
	}
	if again, _ := Convert(ToConvert{Apps: nil, Text: c.Text, Mode: ModeAny, AllTraffic: false}); again.Text != c.Text {
		t.Error("converted twice")
	}
	if r := Check(c.Text, Options{Cursor: -1}); r.Errors != 0 {
		t.Errorf("%s: %+v", c.Text, r)
	}
	apps := []string{"[tag=web]:/bin/a", "[tag=x,route=false]:name:b"}
	if c, err = Convert(ToConvert{Apps: apps, Text: "app[tag=x]:drop:ads.example", Mode: ModeAny, AllTraffic: false}); err != nil || len(c.Apps) != 0 || !strings.Contains(c.Text, "/bin/a") || c.Lost != 0 {
		t.Errorf("%+v %v", c, err)
	}
	if _, err = Convert(ToConvert{Apps: apps, Text: "", Mode: ModeAny, AllTraffic: true}); err == nil {
		t.Error("all traffic of apps with options")
	}
	if _, err = Convert(ToConvert{Apps: apps, Lists: true}); err == nil {
		t.Error("the lists of a policy with apps would count for all")
	}
	if c, err = Convert(ToConvert{Apps: []string{"name:safari"}, Text: "app:(name:curl):drop:a.example"}); err != nil || len(c.Apps) != 0 || !strings.Contains(c.Text, "safari") {
		t.Errorf("a rule for another app: %+v %v", c, err)
	}
	if c, err = Convert(ToConvert{Text: "app:(name:curl):drop:a.example", Lists: true, AllTraffic: true}); err != nil || c.Lost != 0 {
		t.Errorf("a policy without apps: %+v %v", c, err)
	}
	if c, _ = Convert(ToConvert{Apps: nil, Text: "app[tag=none]:a.example", Mode: ModeAny, AllTraffic: false}); c.Lost != 1 || c.Notes[len(c.Notes)-1].Rule != "app[tag=none]:a.example" {
		t.Errorf("%+v", c)
	}
	if c, _ = Convert(ToConvert{Apps: nil, Text: "drop:a.example/x", Mode: ModeIntercept, AllTraffic: false}); c.Lost != 0 || Check(c.Text, Options{Mode: ModeIntercept, Cursor: -1}).Errors != 0 {
		t.Errorf("%+v", c)
	}
}

func TestReadHiss(t *testing.T) {
	text := "@rules 2\r\n\r\nconst a = a.example\r\n$a -> drop\r\n\r\n"
	got, err := ReadList(text)
	if err != nil || !slices.Equal(got.List.Domains, []string{"@rules 2", "", "const a = a.example", "$a -> drop"}) {
		t.Errorf("%q %v", got.List.Domains, err)
	}
	if again, err := ReadList(ListText(got.List)); err != nil || !slices.Equal(again.List.Domains, got.List.Domains) {
		t.Error(again, err)
	}
	for _, bad := range []string{"@rules 2\n", "@rules 2\na.example -> dorp", "@rules 2\n** -> redirect(192.0.2.1)", "@rules 2\nif a.example {\n  extension(\"e\") == \"y\"\n}"} {
		if got, err := ReadList(bad); err == nil || len(got.List.Domains) > 0 {
			t.Errorf("%q is read", bad)
		}
	}
}

func TestFormat(t *testing.T) {
	if got := Format("@rules 2\na.example->drop"); got != "@rules 2\na.example -> drop\n" && got != "@rules 2\na.example -> drop" {
		t.Errorf("%q", got)
	}
	if got := Format("a.example  # x"); got != "a.example  # x" {
		t.Errorf("version 1: %q", got)
	}
}

func TestHissTurns(t *testing.T) {
	r := Check("@rules 2\non time(22:00) -> turn_on(\"Work\"), turn_off(\"Gone\")\non time(23:00) -> turn_on(\"Two\")", Options{Mode: ModeSites, Cursor: -1, Policies: map[string]int{"Work": 1, "Two": 2}})
	if r.Errors != 0 || r.Warnings != 2 || !strings.Contains(r.Lines[2].Warning, "several policies") || !strings.Contains(r.Lines[1].Warning, `no policy "Gone"`) {
		t.Errorf("%+v", r)
	}
}

// Names that an extension declares are checked and suggested.
func TestHissExtensionNames(t *testing.T) {
	names := ask.Names([]config.Extension{{Name: "Kids time", Code: "// @function over(minutes: number = 60): boolean\n// @trigger done\nfunction over() {}"}})
	o := Options{Cursor: -1, Extensions: []string{"Kids time"}, Names: names}
	for text, want := range map[string]string{
		"use over, done from extension \"Kids time\"\na.example and over(5)": "",
		"use other from extension \"Kids time\"\na.example":                  "other",
		"use over from extension \"Work\"\na.example and over()":             "Work",
		"use over from extension \"Kids time\"\na.example and over(\"x\")":   "minutes",
	} {
		got := ""
		for _, l := range Check("@rules 2.1\n"+text, o).Lines {
			got += l.Error
		}
		if (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", text, got)
		}
	}
	text := "@rules 2.1\nuse over from extension \"Kids time\"\na.example and ov"
	o.Cursor = len(text)
	if c := Check(text, o).Completion; c == nil || !slices.ContainsFunc(c.Items, func(i suggest.Item) bool { return strings.HasPrefix(i.Text, "over") }) {
		t.Errorf("%+v", c)
	}
}

func TestUpgrade(t *testing.T) {
	got, err := Upgrade("@rules 2\na.example -> redirect(x.example)\n** -> redirect(y.example)", "")
	if err != nil || got.Lost != 0 || got.Notes == nil || !strings.HasPrefix(got.Text, "@rules 2.1\n") || Check(got.Text, Options{Cursor: -1}).Errors != 0 {
		t.Errorf("%+v %v", got, err)
	}
	for _, x := range [][2]string{{"@rules 2.1\na.example", ""}, {"a.example", ""}, {"@rules 2\na.example", "@rules 2.1\na.example -> record"}} {
		if _, err := Upgrade(x[0], x[1]); err == nil {
			t.Errorf("taken: %q", x)
		}
	}
}

// What is right and can be read wrong is a warning.
func TestHissNotes(t *testing.T) {
	r := Check("@rules 2.1\na.example -> redirect(x.example)\na.example or b.example -> drop", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.Warnings == 0 {
		t.Errorf("%+v", r)
	}
}

// The editor of a policy tells of its MITM rules too.
func TestHissOneText(t *testing.T) {
	r := Check("@rules 2.1\na.example\n@place mitm {\n  a.example -> record\n  b.example\n  !c.example\n}", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 0 || r.MITM != 2 {
		t.Errorf("%+v", r)
	}
	r = Check("@rules 2.1\na.example -> drpo\n@place mitm {\n  a.example -> recrod\n}", Options{Mode: ModeSites, Cursor: -1})
	if r.Errors != 2 || r.Lines[1].Error == "" || r.Lines[3].Error == "" {
		t.Errorf("%+v", r)
	}
}

// A list from elsewhere can have MITM rules, but none that runs an extension.
func TestReadHissTab(t *testing.T) {
	for rule, bad := range map[string]bool{"a.example -> record": false, "a.example -> run(\"Kids\")": true} {
		if got, err := readHiss([]string{"@rules 2.1", "@place mitm", rule}); (err != nil) != bad || !bad && got.MITM != 1 {
			t.Errorf("%s: %v", rule, err)
		}
	}
}
