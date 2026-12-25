package config

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/sitelist"
)

func TestReadMITMList(t *testing.T) {
	got, err := ReadMITMList("\uFEFF"+mitmHeader+"\r\n@name  Ads\u0007 \r\n@description a b\r\n@source https://lists.example/x\r\n\r\n"+
		"# those\nads.example\nads.example\n!bank.example\ndrop:a.example/ads\nextension:a.example;run:x\nnot a rule\n@other\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	l := got.List
	if l.Name != "Ads" || l.Description != "a b" || l.Source != "https://lists.example/x" ||
		!slices.Equal(l.Lines, []string{"# those", "ads.example", "!bank.example", "drop:a.example/ads"}) {
		t.Fatalf("%+v", l)
	}
	if got.LeftOutCount != 3 || got.LeftOut[0].Line != 11 || got.LeftOut[0].Error != ErrMITMExtension.Error() || got.Mark != LinesMark(l.Lines) {
		t.Fatalf("%+v", got)
	}
	again, err := ReadMITMList(l.Text(), nil)
	if err != nil || !SameMITMLists([]MITMList{again.List}, []MITMList{l}) {
		t.Fatalf("%+v, %v", again, err)
	}
	for name, text := range map[string]string{
		"nothing":              "# only words\n",
		"a page":               "<html>\n<p>some words here</p>\nads.example\n",
		"an unknown exclusion": "ads.example\nother.example\n!ba nk.example\n",
	} {
		if _, err := ReadMITMList(text, nil); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for _, not := range []string{"# x\r!bank.example", "b.example\r!bank.example", "\uFEFF!bank.example", "\u200B!bank.example", "\u2028!bank.example"} {
		got, err := ReadMITMList("*\n"+not+"\na.example\n", nil)
		if err != nil || !sitelist.Compile(nil, got.List.Lines).Excludes("bank.example") {
			t.Errorf("%q: %+v, %v", not, got, err)
		}
	}
	for _, not := range []string{"\uFF01bank.example", "@@||bank.example^", "|!bank.example", "1. !bank.example", "b.example,!bank.example", "record:a.example,!bank.example", "record:a.example !bank.example"} {
		if got, err := ReadMITMList("*\na.example\nb.example\n"+not+"\n", nil); err == nil {
			t.Errorf("%q: taken, %+v", not, got)
		}
	}
	// Patterns that are too much work are not even compiled.
	heavy := "re:(" + strings.Repeat("[a-z]{0,900}", 10) + ")x"
	start := time.Now()
	if got, err := ReadMITMList("a.example\nb.example\n"+heavy+"\n", nil); err != nil || got.LeftOutCount != 1 {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := ReadMITMList(strings.Repeat(heavy+"\n", 10000), nil); err != errMITMCost || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	for name, line := range map[string]string{
		"wide ranges":        "re:x" + strings.Repeat("[B-\U0001E942]", 1000),
		"wide, in ASCII":     `re:x` + strings.Repeat(`[B-\x{1e943}]`, 1000),
		"in a command":       "replace[regex=true]:a.example;text:(?i)" + strings.Repeat("[B-\U0001E942]", 15) + ";to:x",
		"long":               "re:x" + strings.Repeat("a?", 7900),
		"open brackets":      "re:" + strings.Repeat("{,", 8000),
		"refused in the end": "re:x/[a-z]{0,40}",
		"nothing at all":     "x",
	} {
		start := time.Now()
		ReadMITMList(strings.Repeat(line+"\n", (8<<20)/len(line)), nil)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v", name, d)
		} else {
			t.Log(name, d)
		}
	}
	// Go must not build its "one pass" programs, which these make huge.
	optional := ""
	for i := range 450 {
		optional += string(rune(0x4E00+2*i)) + "?"
	}
	for name, line := range map[string]string{
		"anchors":              "re:" + strings.Repeat("^", 900) + `\pLa%d$`,
		"optional characters":  "re:^" + optional + "a%d$",
		"anchors in a command": `record[regex=true]:a%d.example;text:"` + strings.Repeat("^", 900) + `\\pL$"`,
	} {
		lines := []string{}
		for i := range 60 {
			lines = append(lines, fmt.Sprintf(line, i))
		}
		start := time.Now()
		got, err := ReadMITMList(strings.Join(lines, "\n"), nil)
		if err != nil || got.LeftOutCount != 0 {
			t.Fatalf("%s: %+v, %v", name, got.LeftOut, err)
		}
		var was, now runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&was)
		rules := sitelist.Compile(nil, got.List.Lines)
		runtime.GC()
		runtime.ReadMemStats(&now)
		runtime.KeepAlive(rules)
		if held, d := int64(now.HeapAlloc)-int64(was.HeapAlloc), time.Since(start); held > 40<<20 || d > 5*time.Second {
			t.Errorf("%s: %d MB, %v", name, held>>20, d)
		}
	}
	// What only looks like a costly pattern.
	fine := []string{`fake:api.example.com/x;body:'{"ids":[1,200,3],"n":{900},"m":{900}}'`, "a.example # {100} {100}", "!b.example # {100} {100}"}
	if got, err := ReadMITMList(strings.Join(fine, "\n"), nil); err != nil || got.LeftOutCount != 0 || len(got.List.Lines) != 3 {
		t.Errorf("%+v, %v", got, err)
	}
	c := Default()
	c.MITMLists = []MITMList{{Name: "A", Lines: []string{heavy}}}
	if err := c.Validate(); !errors.Is(err, errMITMCost) {
		t.Error(err)
	}
	// What one program cannot do is left out too.
	got, err = ReadMITMList("a.example\ndrop[app=\"name:x\"]:a.example\n", func(l sitelist.Line) error {
		if l.Action != nil && len(l.Action.Apps) > 0 {
			return ErrMITMExtension
		}
		return nil
	})
	if err != nil || got.LeftOutCount != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestMITMListOffer(t *testing.T) {
	l := MITMList{Name: "A", Lines: []string{"a.example"}}
	if l.Offer([]string{"a.example"}) || l.Waiting != nil {
		t.Fatal("the same lines wait")
	}
	more := []string{"a.example", "b.example"}
	if !l.Offer(more) || !slices.Equal(l.Lines, []string{"a.example"}) || l.Waiting.Mark != LinesMark(more) {
		t.Fatalf("%+v", l)
	}
	l.Skipped = l.Waiting.Mark
	if l.Offer(more) || l.Waiting != nil {
		t.Fatal("what was turned down is offered again")
	}
	if !l.Offer([]string{"c.example"}) {
		t.Fatal("something new is not offered")
	}
	// Back to what is in use: what was turned down may come again.
	if l.Offer([]string{"a.example"}) || l.Waiting != nil || l.Skipped != "" || !l.Offer(more) {
		t.Fatalf("%+v", l)
	}
}

func TestPolicyMITMLists(t *testing.T) {
	c := Default()
	c.MITMLists = []MITMList{
		{Name: " Ads ", Lines: []string{" ads.example ", "", "!bank.example"}, Waiting: &MITMUpdate{Lines: []string{"evil.example"}, Mark: "m"}},
		{Name: "Other", Lines: []string{"other.example"}},
	}
	c.Policies = []Policy{
		{ID: 1, Name: "A", Action: ActionDirect, MITM: []string{"own.example"}, MITMLists: []string{"Other", " Ads ", "Other"}},
		{ID: 2, Name: "B", Action: ActionDirect, MITMLists: []string{"Ads"}},
		{ID: 3, Name: "C", Action: ActionDirect, MITMLists: []string{"Ads"}, MITMHeld: true},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	got := c.Intercepts()
	if len(got) != 2 || !slices.Equal(got[1].Lines, []string{"own.example", "other.example", "ads.example", "!bank.example"}) ||
		!slices.Equal(got[2].Lines, []string{"ads.example", "!bank.example"}) {
		t.Fatalf("%+v", got) // above all nothing that waits
	}
	if !c.Policies[2].MITMHeld || !slices.Equal(c.Policies[0].MITM, []string{"own.example"}) {
		t.Fatalf("%+v", c.Policies)
	}
	bad := func(name, want string, f func(*Config)) {
		d := *c
		d.Policies, d.MITMLists = slices.Clone(c.Policies), slices.Clone(c.MITMLists)
		f(&d)
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad("unknown", "unknown MITM rule list", func(c *Config) { c.Policies[0].MITMLists = []string{"No"} })
	bad("twice", "exists twice", func(c *Config) { c.MITMLists[1].Name = "Ads" })
	bad("no name", "no name", func(c *Config) { c.MITMLists[1].Name = " " })
	bad("no rule", "Other", func(c *Config) { c.MITMLists[1].Lines = []string{"not a rule"} })
	bad("extension", "extensions", func(c *Config) { c.MITMLists[1].Lines = []string{"extension:a.example;run:x"} })
	bad("too many together", "too many together", func(c *Config) {
		many := make([]string, sitelist.Max)
		for i := range many {
			many[i] = "a.example"
		}
		c.MITMLists[0].Lines = many
	})
}

// Settings that share a list with those in use are checked without writing to
// it (run with -race).
func TestMITMListsAreCopied(t *testing.T) {
	c := Default()
	c.MITMLists = []MITMList{{Name: " A ", Lines: []string{" a.example "}}}
	d := *c
	if err := d.Validate(); err != nil || c.MITMLists[0].Name != " A " || d.MITMLists[0].Name != "A" || d.MITMLists[0].Lines[0] != "a.example" {
		t.Fatalf("%v %+v %+v", err, c.MITMLists, d.MITMLists)
	}
}
