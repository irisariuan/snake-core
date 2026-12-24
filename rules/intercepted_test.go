package rules

import (
	"strings"
	"testing"
)

func TestIntercepted(t *testing.T) {
	text := "example.com\n# why\n\n!~bank\ndrop:a.test\n asn:13335\n*\nEXAMPLE.com\napp:/x\nnas"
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
	if want := "site: site[ site:mode:global; **. = ~ re: ! seen.test"; strings.Join(got, " ") != want {
		t.Errorf("%q", got)
	}
}

func TestInterceptedActions(t *testing.T) {
	text := "site[in=upload]:a.test/x;block:secret #1\nsite[app=]:a.test;block\nsite[app=pid:x]:a.test;block\na.test;block\na.test;record\na.test;block\n!site:b.test # no\na.test;replace:x;to:y"
	r := Check(text, Options{Mode: ModeIntercept, Cursor: -1})
	for i, l := range r.Lines {
		if (l.Error != "") != (i == 1 || i == 2) || (l.Warning != "") != (i == 0 || i == 3 || i == 5) {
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
	if m := r.Lines[0].Mark; m == nil || m.Len != len("site[in=upload]:a.test/x;block:secret #1") {
		t.Errorf("%+v", m)
	}
	if n := len(r.Lines[7].Parts); n != 3 {
		t.Errorf("%+v", r.Lines[7].Parts)
	}
}

func TestInterceptedLimit(t *testing.T) {
	r := Check(strings.Repeat("a.test/x;block\n", 70), Options{Mode: ModeIntercept, Cursor: -1})
	if r.Errors != 6 || r.Lines[63].Error != "" || r.Lines[64].Error == "" {
		t.Errorf("%d errors", r.Errors)
	}
}
