package rulelang

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

var placeOf = map[string]*Place{"connections": Connections, "interception": Interception}

func TestLanguageDoc(t *testing.T) {
	b, err := os.ReadFile("LANGUAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	doc, n := string(b), 0
	for _, m := range regexp.MustCompile("(?s)<!-- check: (\\w+) -->\n\n```\n(.*?)```").FindAllStringSubmatch(doc, -1) {
		must(t, m[2], placeOf[m[1]])
		n++
	}
	for _, m := range regexp.MustCompile(`(?s)<!-- pairs: (\w+) -->\n\n(.*?)\n\n`).FindAllStringSubmatch(doc, -1) {
		for _, l := range strings.Split(m[2], "\n")[2:] {
			c := strings.Split(strings.ReplaceAll(l, `\|`, "\x00"), "|")
			old := strings.ReplaceAll(strings.Trim(c[1], " `"), "\x00", "|")
			must(t, strings.ReplaceAll(strings.Trim(c[2], " `"), "\x00", "|"), placeOf[m[1]])
			if err := version1(old, m[1]); err != nil {
				t.Errorf("version 1 %q: %v", old, err)
			}
			n++
		}
	}
	if n < 35 {
		t.Errorf("only %d examples found", n)
	}
}

func version1(s, place string) error {
	if place == "interception" {
		_, err := sitelist.Read(s)
		return err
	}
	switch {
	case strings.HasPrefix(s, "app:("):
		_, err := config.ParseAppSite(s)
		return err
	case strings.HasPrefix(s, "app:"):
		_, err := config.ParseApp(s[4:])
		return err
	case strings.HasPrefix(s, "cidr:"):
		return nil
	}
	if _, errs := match.Compile([]string{s}); len(errs) > 0 {
		return &Error{Text: errs[0].Error}
	}
	return nil
}
