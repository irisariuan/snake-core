package rules

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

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
