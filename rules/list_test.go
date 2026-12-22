package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
)

func TestReadList(t *testing.T) {
	r, err := ReadList("\uFEFF# snake rules v1\r\n@name Video\r\n@source https://lists.example/video.rules\r\n" +
		"netflix.com\r\n||ads.example.com^\r\n0.0.0.0 track.example.org\r\nasn:2906\r\ncidr:23.246.0.0/18\r\n" +
		"!192.0.2.0/24\r\napp:(name:curl):example.net\r\napp[tag=x]:example.net\r\nnot a rule\r\n")
	if err != nil {
		t.Fatal(err)
	}
	want := config.RuleList{Name: "Video", Source: "https://lists.example/video.rules",
		Domains: []string{"netflix.com", "ads.example.com", "=track.example.org", "!192.0.2.0/24", "app:(name:curl):example.net"},
		ASNs:    []int{2906}, CIDRs: []string{"23.246.0.0/18"}}
	if !reflect.DeepEqual(r.List, want) {
		t.Errorf("list %+v", r.List)
	}
	if r.Converted != 2 || r.LeftOutCount != 2 || r.LeftOut[0].Line != 11 || r.LeftOut[1].Line != 12 {
		t.Errorf("%+v", r)
	}
	// What was read can be saved, and read again.
	c := config.Default()
	c.RuleLists = []config.RuleList{r.List}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	again, err := ReadList(ListText(r.List))
	if err != nil || !reflect.DeepEqual(again.List, want) || again.LeftOutCount != 0 {
		t.Errorf("again: %+v %v", again, err)
	}
}

func TestReadListRefuses(t *testing.T) {
	for _, text := range []string{"", "# only a comment\n", "<!DOCTYPE html>\n<html>\n<body class=\"x\">\nexample.com\n</body>\n</html>\n"} {
		if r, err := ReadList(text); err == nil {
			t.Errorf("%q: %+v", text, r)
		}
	}
	// Many lines left out are counted, not all told.
	text := strings.Repeat("a b c\n", 60)
	for i := range 100 {
		text += fmt.Sprintf("x%d.example\n", i)
	}
	r, err := ReadList(text)
	if err != nil || r.LeftOutCount != 60 || len(r.LeftOut) != LeftOutMax || len(r.List.Domains) != 100 {
		t.Errorf("%d %d %d %v", r.LeftOutCount, len(r.LeftOut), len(r.List.Domains), err)
	}
}

// readBack fails when a list that was read cannot be saved, or is not
// the same after it was written and read again.
func readBack(t *testing.T, text string) config.RuleList {
	t.Helper()
	r, err := ReadList(text)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	c := config.Default()
	r.List.Name = "x"
	c.RuleLists = []config.RuleList{r.List}
	if err := c.Validate(); err != nil {
		t.Errorf("%q: %v", text, err)
	}
	again, err := ReadList(ListText(r.List))
	slices.Sort(r.List.ASNs) // ListText sorts them
	if err != nil || !reflect.DeepEqual(again.List, r.List) {
		t.Errorf("%q: %+v, again %+v %v", text, r.List, again.List, err)
	}
	return r.List
}

func TestReadListAddresses(t *testing.T) {
	l := readBack(t, "1.2.3.0/24 # home\n5.6.7.8\n2001:db8::/32\ncidr:192.0.2.0/24\n||203.0.113.9^\n5.6.7.8\n!10.0.0.1\na.example\n")
	if !slices.Equal(l.CIDRs, []string{"1.2.3.0/24", "5.6.7.8", "2001:db8::/32", "192.0.2.0/24", "203.0.113.9"}) || !slices.Equal(l.Domains, []string{"!10.0.0.1", "a.example"}) {
		t.Errorf("%+v", l)
	}
	r, _ := ReadList("a.example\nb.example\nc.example\n!10.0.0.0/33\n10.0.0.0/33\ncidr:1.2.3.0/024\nd.example\ne.example\n||ads*.example.com/banner\n*.example..\n")
	if r.LeftOutCount != 5 || len(r.List.CIDRs) != 0 || len(r.List.Domains) != 5 {
		t.Errorf("%+v", r)
	}
}

func TestReadListRoutes(t *testing.T) {
	// The end of a rule stays its end without the lines after it.
	l := readBack(t, "route:b.example;\n\nexample.com\nif:or:(a.example,\n  c.example)\nthen:route:d.example\nroute:e.example;\napp:(name:curl):f.example\ng.example\n")
	if len(l.Domains) != 6 || strings.HasSuffix(l.Domains[0], ";") {
		t.Errorf("%q", l.Domains)
	}
	// One without an end takes none of the others with it.
	r, err := ReadList("if:or:(a.example,\n" + strings.Repeat("b.example\nc.example\n", 100))
	if err != nil || r.LeftOutCount != 1 || r.LeftOut[0].Line != 1 || len(r.List.Domains) != 2 {
		t.Errorf("%+v %v", r, err)
	}
}

func TestReadListLimits(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	plain := ""
	for i := range 20000 {
		plain += fmt.Sprintf("x%d.example\n", i)
	}
	for name, text := range map[string]string{
		"open":     plain + "if:(\n" + strings.Repeat("a.example\n", 100000),
		"many":     plain + strings.Repeat("if:(\n", 15000),
		"branches": plain + "if:a.example;\n" + strings.Repeat("then:b.example;\n", 15000),
		"regex":    plain + strings.Repeat("/1.{1000}/\n", 5000),
		"nested":   plain + strings.Repeat("if:(/a.{1000}/ or /b.{1000}/);then:route:c.example\n", 500),
		"line":     plain + long,
		"names":    plain + "@name " + long + "\n@source " + long,
	} {
		start := time.Now()
		r, err := ReadList(text)
		if err != nil || len(r.List.Domains) < 20000 {
			t.Errorf("%s: %d %v", name, len(r.List.Domains), err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", name, d)
		}
		if b, _ := json.Marshal(r.LeftOut); len(b) > 50000 {
			t.Errorf("%s: %d bytes about lines left out", name, len(b))
		}
		if n := len(r.List.Domains); n > 20100 {
			t.Errorf("%s: %d rules", name, n)
		}
	}
	r, _ := ReadList("@name A\x1b[2J\u202eb\x00c\n@source javascript:alert(1)\na.example\n")
	if r.List.Name != "A[2Jbc" || r.List.Source != "" {
		t.Errorf("%q %q", r.List.Name, r.List.Source)
	}
}

func FuzzReadList(f *testing.F) {
	f.Add("route:b.example;\n\nexample.com\n||a.example^$third-party\n!10.0.0.0/8\nif:a.example;then:drop:b.example;else:route:/x/")
	f.Add("app:(name:curl):example.net\ncidr:1.2.3.4\ndrop[type=pretend]:asn:5\nsession:x.example\nasn:9\n# c\nroute:a.example;if:b.example")
	f.Fuzz(func(t *testing.T, text string) {
		if _, err := ReadList(text); err != nil {
			return
		}
		readBack(t, text)
	})
}
