package rules

import (
	"strings"
	"testing"
)

func TestIntercepted(t *testing.T) {
	text := "example.com\n# why\n\n!~bank\nsession:a.test\n asn:13335\n*\nEXAMPLE.com\napp:/x\n=nas"
	r := Check(text, Options{Mode: ModeIntercept, Cursor: -1})
	if r.Errors != 3 || r.Warnings != 2 || r.Completion != nil || len(r.Lines) != 10 {
		t.Fatalf("%+v", r)
	}
	for i, l := range r.Lines {
		bad, warn := i == 4 || i == 5 || i == 8, i == 6 || i == 7
		if (l.Error != "") != bad || (l.Warning != "") != warn || (l.Mark != nil) != (bad || warn) {
			t.Errorf("%+v", l)
		}
	}
	if r.Lines[1].Kind != Note || r.Lines[2].Kind != Blank || !strings.Contains(r.Lines[7].Warning, "line 1") {
		t.Errorf("%+v", r.Lines)
	}
	r = Check("", Options{Mode: ModeIntercept, Recent: Recent{Names: []string{"seen.test"}}})
	var got []string
	for _, it := range r.Completion.Items {
		got = append(got, it.Text)
	}
	if want := "drop: record: replace: remove: append: header: rewrite: slow: extension: fake: **. = ~ re: ! seen.test"; strings.Join(got, " ") != want {
		t.Errorf("%q", got)
	}
}

func TestInterceptedActions(t *testing.T) {
	text := "drop[in=upload]:a.test/x;text:\"secret; #1\" # why\ndrop[app=]:a.test\ndrop[app=pid:x]:a.test\ndrop:a.test\nrecord:a.test\ndrop:a.test\n!b.test # no\nreplace:a.test;text:x;to:y\nheader[status=404]:a.test;set:\"A: b\"\nappend:a.test;field:a;value:b\nslow[speed=1MB]:a.test"
	r := Check(text, Options{Mode: ModeIntercept, Cursor: -1})
	for i, l := range r.Lines {
		if (l.Error != "") != (i == 1 || i == 2) || (l.Warning != "") != (i == 3 || i == 5) {
			t.Errorf("%+v", l)
		}
		end := 0
		for _, p := range l.Parts {
			if p.Start < end && p.Kind != Comment || p.Len <= 0 {
				t.Errorf("line %d: parts %+v", i, l.Parts)
			}
			end = p.Start + p.Len
		}
	}
	if p := r.Lines[0].Parts; p[len(p)-1].Kind != Comment || p[len(p)-1].Len != len(" # why") {
		t.Errorf("%+v", p)
	}
	l := Check(`drop:a.test;text:"x" # "y`+"\n"+`drop:a.test;text:a b # c`, Options{Mode: ModeIntercept, Cursor: -1}).Lines
	if l[0].Error != "" || l[1].Error == "" || l[1].Mark == nil {
		t.Errorf("%+v", l)
	}
	if n := len(r.Lines[7].Parts); n != 4 {
		t.Errorf("%+v", r.Lines[7].Parts)
	}
}

func TestInterceptedLimit(t *testing.T) {
	r := Check(strings.Repeat("drop:a.test/x\n", 70), Options{Mode: ModeIntercept, Cursor: -1})
	if r.Errors != 6 || r.Lines[63].Error != "" || r.Lines[64].Error == "" {
		t.Errorf("%d errors", r.Errors)
	}
}
