package sitelist

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/content"
)

func TestConditions(t *testing.T) {
	show := func(cs []content.Condition) (s string) {
		for _, c := range cs {
			if s += " " + c.Name; c.Value != nil {
				s += "=" + *c.Value
			}
		}
		return s
	}
	for line, want := range map[string]string{
		`drop[param="id=1"]:a.test`:                                      "u/url block ? id=1 > <",
		`drop[param=id=1;param=x]:a.test`:                                "u/url block ? id=1 x > <",
		`drop[ReqHeader="x-test: a: b"]:a.test`:                          "u/url block ? > X-Test=a: b <",
		`record[respheader=etag]:a.test`:                                 "d/whole record ? > < Etag",
		`replace[param="q=a b";respheader="X-A:"]:a.test;text:o;to:n`:    "d/body replace n ? q=a b > < X-A=",
		`drop[respheader=x-a;part=headers]:a.test;text:o`:                "d/headers block ? > < X-A",
		`header[respheader=x-a]:a.test;delete:x-b`:                       "d/headers header delete x-b= ? > < X-A",
		`header[param=a]:a.test;delete:x-b`:                              "u/headers header delete x-b= ? a > <",
		`slow[delay=1s;respheader=x-a]:a.test`:                           "d/whole slow 1s 0 ? > < X-A",
		`append[reqheader=x-a]:a.test;body:x`:                            "d/body append x ? > X-A <",
		`remove[param="a=\"]\""]:a.test;field:ads`:                       `d/body replace field:1 remove ? a="]" > <`,
		`record[part=message;respheader=x-a]:a.test;text:x`:              "u/message record ? > < X-A|d/message record ? > < X-A",
		`extension[respheader=x-a]:a.test;run:ads`:                       "d/whole extension ? > < X-A",
		`fake[status=404;header="X-B: 1";reqheader=x-a;param=a=]:a.test`: "u/url fake ? a= > X-A <",
	} {
		l, err := Read(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		var got []string
		for _, r := range l.Action.Rules {
			got = append(got, said(&Action{Rules: []*content.Rule{r}})+fmt.Sprintf(" ?%s >%s <%s", show(r.Params), show(r.Asked), show(r.Answered)))
		}
		if s := strings.Join(got, "|"); s != want || l.Warning != "" {
			t.Errorf("%s:\n%s %q\n%s", line, s, l.Warning, want)
		}
	}
	for line, want := range map[string]error{
		`drop[param="=1"]:a.test`: errCondParam, `drop[param="?id=1"]:a.test`: errCondParam, `drop[param="id = 1"]:a.test`: errCondParam, `drop[param="q=1 "]:a.test`: errCondParam, `drop[param="q=a\nb"]:a.test`: errCondParam, `drop[param="q=a%20b"]:a.test`: errCondPercent, `drop[param="utm_*=1"]:a.test`: errCondStar, `drop[reqheader=X-*]:a.test`: errCondStar, `drop[reqheader="X-A: a\nb"]:a.test`: errCondValue, `drop[param="a=1&b=2"]:a.test`: errCondAnd,
		`drop[reqheader="a b"]:a.test`: errCondHeader, `drop[reqheader="x=1"]:a.test`: errCondHeader,
		`drop[reqheader="Host: b.test"]:a.test`: errCondHost, `drop[respheader=upgrade]:a.test`: errCondConn,
		`drop[reqheader=x: 1]:a.test`: errNeedQuotes, `drop[in=upload;respheader=x]:a.test;text:a`: errStatusDown,
		`drop[part=url;respheader=x]:a.test;text:a`: errStatusDown, `slow[in=upload;delay=1s;respheader=x]:a.test`: errStatusDown,
	} {
		if _, err := Read(line); !errors.Is(err, want) {
			t.Errorf("%s: %v", line, err)
		}
	}
	if _, err := Read("fake[respheader=x]:a.test"); err == nil {
		t.Error("fake: has no answer of the site")
	}
}

func TestUpgradeLeavesConditions(t *testing.T) {
	if l := `drop[param="id=1"]:a.test`; Upgrade(l) != l {
		t.Error(Upgrade(l))
	}
}

func TestFakeConditions(t *testing.T) {
	f := Fake{Site: "a.test", Status: 200, Params: []string{"q=a; b", "id"}, ReqHeaders: []string{"X-Test: 1"}, Headers: []Header{{"X-B", "2"}}}
	line, err := f.Line()
	if err != nil || line != `fake[param="q=a; b";param=id;reqheader="X-Test: 1";header="X-B: 2"]:a.test` {
		t.Fatal(line, err)
	}
	g, ok := ReadFake(line)
	if !ok || !slices.Equal(g.Params, f.Params) || !slices.Equal(g.ReqHeaders, f.ReqHeaders) || len(g.Headers) != 1 {
		t.Errorf("%+v", g)
	}
	f.Params = []string{"a&b"}
	if _, err := f.Line(); !errors.Is(err, errCondAnd) {
		t.Error(err)
	}
}
