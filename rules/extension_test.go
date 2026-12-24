package rules

import (
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/rulefile"
)

func TestExtensionRules(t *testing.T) {
	mine := []string{"work-hours", "Sorter"}
	res := Check("extension:work-hours\nextension:sorter;is:games\nextension:gone\nextension:a b\n!extension:sorter", Options{Cursor: -1, Extensions: mine})
	for i, want := range []string{"", "", `there is no extension "gone"`, "only letters", "cannot be combined"} {
		if l := res.Lines[i]; !strings.Contains(l.Warning+l.Error, want) || want == "" && l.Warning+l.Error != "" {
			t.Errorf("line %d: %+v", i+1, l)
		}
	}
	if res := Check("extension:gone", Options{Cursor: -1}); res.Warnings > 0 {
		t.Errorf("not known what there is: %+v", res)
	}
	if res := Check("app[tag=x]:extension:sorter", Options{Cursor: -1}); !strings.Contains(res.Lines[0].Error, "cannot be for one app") {
		t.Errorf("%+v", res)
	}

	for text, want := range map[string]string{
		"ext|":                      "extension: extension[onfail=block]:",
		"extension:|":               "work-hours Sorter",
		"extension:s|":              "Sorter work-hours",
		"extension:Sorter;|":        "is:",
		"extension:Sorter; i|":      "is:",
		"extension:Sorter;is:|":     "",
		"extension:Sorter;is:a|":    "",
		"extension[|":               "onfail=",
		"extension[onfail=|":        "block",
		"extension[onfail=block|":   "block]:",
		"extension[onfail=block]:|": "work-hours Sorter",
		"extension[ttl=|":           "",
		"drop[onf|":                 "",
		"app[tag=x]:ext|":           "",
	} {
		before, after, _ := strings.Cut(text, "|")
		got := ""
		if c := Check(before+after, Options{Mode: ModeSites, Cursor: u16(before), Extensions: mine}).Completion; c != nil {
			var all []string
			for _, it := range c.Items {
				all = append(all, it.Text)
			}
			got = strings.Join(all, " ")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	if c := Check("ext", Options{Cursor: 3}).Completion; c != nil && len(c.Items) > 0 {
		t.Errorf("suggested where nobody asks extensions: %+v", c.Items)
	}
}

// A list of someone else's does not get to use the person's extensions.
func TestExtensionInList(t *testing.T) {
	got, err := ReadList("a.example\nb.example\nc.example\nd.example\ne.example\nf.example\nextension:guard\nextension[onfail=block]:guard;is:x\nserver=/extension:guard/")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.List.Domains, " ") != "a.example b.example c.example d.example e.example f.example" || got.LeftOutCount != 3 {
		t.Errorf("%+v", got)
	}
	if r := rulefile.Parse("extension:guard", true); len(r.Errors) != 1 || r.Errors[0].Message != rulefile.ErrExtension {
		t.Errorf("%+v", r)
	}
	if r := rulefile.Parse("extension:guard", false); len(r.Errors) > 0 {
		t.Errorf("the person's own file: %+v", r)
	}
}

func TestExtensionLines(t *testing.T) {
	mine := []string{"Clean", "guard"}
	res := Check("extension:a.example;run:clean\nextension:a.example;run:gone\nextension:Clean", Options{Mode: ModeIntercept, Cursor: -1, Extensions: mine})
	for i, want := range []string{"", `there is no extension "gone"`, ";run:"} {
		if l := res.Lines[i]; !strings.Contains(l.Warning+l.Error, want) || want == "" && l.Warning+l.Error != "" {
			t.Errorf("line %d: %+v", i+1, l)
		}
	}
	if p := res.Lines[0].Parts; p[len(p)-1].Kind != Name {
		t.Errorf("%+v", p)
	}
	line := "extension:a.example;run:"
	if c := Check(line, Options{Mode: ModeIntercept, Cursor: len(line), Extensions: mine}).Completion; c == nil || len(c.Items) != 2 {
		t.Errorf("%+v", c)
	}
}
