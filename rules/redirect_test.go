package rules

import (
	"strings"
	"testing"
)

// Who keeps a list must not be able to lead sites elsewhere.
func TestReadListRedirect(t *testing.T) {
	r, err := ReadList("a.example\nb.example\nc.example\nredirect:bank.example;to:192.0.2.1\napp:(name:curl):redirect:bank.example;to:192.0.2.1\n")
	if err != nil || strings.Join(r.List.Domains, " ") != "a.example b.example c.example" || r.LeftOutCount != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, l := range r.LeftOut {
		if !strings.Contains(l.Error, "cannot redirect") {
			t.Errorf("%+v", l)
		}
	}
}

func TestRedirectSuggestsNames(t *testing.T) {
	for text, start := range map[string]int{"redirect:sh": 9, "redirect:=sh": 10, "redirect:a.example;to: sh": 23} {
		c := Check(text, Options{Mode: ModeSites, Cursor: len(text), Recent: Recent{Names: []string{"shop.example"}}}).Completion
		if c == nil || len(c.Items) != 1 || c.Items[0].Text != "shop.example" || c.Start != start || c.End != len(text) {
			t.Errorf("%q: %+v", text, c)
		}
	}
}
