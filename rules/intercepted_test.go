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
	if want := "**. = ~ re: ! seen.test"; strings.Join(got, " ") != want {
		t.Errorf("%q", got)
	}
}
