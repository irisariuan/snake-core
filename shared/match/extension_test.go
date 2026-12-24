package match

import (
	"strings"
	"testing"
)

func TestExtensionRules(t *testing.T) {
	for in, want := range map[string]string{
		"extension:work-hours":                       "extension:work-hours",
		" Extension : Work_Hours.2 # while at work":  "extension:Work_Hours.2",
		"extension:sorter; IS: Games":                "extension:sorter;is:Games",
		"extension[ OnFail = Block ]: guard ":        "extension[onfail=block]:guard",
		"extension[onfail=block]:工作;is:遊戲":           "extension[onfail=block]:工作;is:遊戲",
		"EXTENSION[onfail=block;]:guard;is:a.b-c_d1": "extension[onfail=block]:guard;is:a.b-c_d1",
	} {
		p, err := Parse(in)
		if err != nil || p.Raw != want || p.Kind != Script {
			t.Errorf("%q: %+v, %v", in, p, err)
		}
		if again := Normalize(p.Raw); again != p.Raw {
			t.Errorf("%q becomes %q", p.Raw, again)
		}
	}
	for in, why := range map[string]string{
		"extension:":                             "name the extension",
		"extension:two words":                    "only letters",
		"extension:a/b":                          "only letters",
		"extension:example.com;run:clean":        "only ;is: can stand",
		"extension:a;is:":                        "after is:",
		"extension:a;is:block":                   "own",
		"extension:a;is:Yes":                     "own",
		"extension:a;is:x;is:y":                  "word after is:",
		"extension[]:a":                          "write the option",
		"extension[onfail=block:a":               "write the option",
		"extension[onfail=block]a":               "write the option",
		"extension[onfail=direct]:a":             "onfail must be block",
		"extension[ttl=1h]:a":                    "onfail=block only",
		"extension[onfail=block;onfail=block]:a": "twice",
		"!extension:a":                           "cannot be combined",
		"drop:extension:a":                       "cannot be combined",
		"session:extension:a":                    "domain rule",
		"redirect:extension:a;to:b.example":      "one site",
		"if:extension:a;then:drop:x.example":     "only domain rules",
		"route:or:(extension:a, example.com)":    "only domain rules",
		"extension:" + strings.Repeat("a", 65):   "too long",
	} {
		_, errs := Compile([]string{in})
		if len(errs) != 1 || !strings.Contains(errs[0].Error, why) {
			t.Errorf("%q: %+v, want %q", in, errs, why)
		}
	}
	set, errs := Compile([]string{"extension.example.com", "extension:a", "extensions.example"})
	if len(errs) > 0 || len(set.Extensions) != 1 || len(set.Include) != 2 || set.Empty() {
		t.Errorf("%+v %v", set, errs)
	}
	if r := set.MatchAny("a"); r.Matched {
		t.Errorf("the name of an extension matches as a site: %+v", r)
	}
	if got := Extensions([]string{"extension:A", "extension:a;is:x", "a.example", "extension:b #x", "extension:"}); strings.Join(got, " ") != "A b" {
		t.Error(got)
	}
}
