package inspect

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

func rule(dir, where, pat, action, repl string, regex bool) config.ContentRule {
	return config.ContentRule{Direction: dir, Where: where, Pattern: pat, Regex: regex, Action: action, Replace: repl}
}

func TestSetFor(t *testing.T) {
	r := rule("upload", "url", "/", "block", "", false)
	site, app := r, r
	site.Sites, app.Apps = []string{"other.example"}, []string{"/Applications/Browser.app"}
	off := r
	off.Disabled = true
	set := Compile([]config.ContentRule{site, app, off})
	browser := config.App{Path: "/Applications/Browser.app/Contents/MacOS/Browser"}
	for _, c := range []struct {
		app  config.App
		site string
		want int
	}{{browser, "a.other.example", 2}, {browser, "b.example", 1}, {config.App{Path: "/bin/curl"}, "other.example", 1}, {config.App{}, "b.example", 0}} {
		n := 0
		if s := set.For(c.app, c.site); s != nil {
			n = len(s.Rules)
		}
		if n != c.want {
			t.Errorf("%+v: %d rules", c, n)
		}
	}
	if s := Compile([]config.ContentRule{off}); s.For(browser, "b.example") != nil {
		t.Error("a rule that is off")
	}
}

func TestBegin(t *testing.T) {
	h := &Hub{}
	h.After(0) // a viewer
	for _, set := range []*Set{nil, Compile([]config.ContentRule{rule("upload", "headers", "accept", "record", "", false)})} {
		x := Begin(set, h, config.App{ID: "app"}, "a.example", "h2")
		req, _ := http.NewRequest("GET", "https://a.example/x", nil)
		req.Header.Set("Accept-Encoding", "gzip, br")
		x.Request(req, "a.example")
		if got := req.Header.Get("Accept-Encoding"); got != "gzip" {
			t.Errorf("encodings %q", got)
		}
	}
	l := h.After(0).Events
	if len(l) != 2 || l[0].App.(config.App).ID != "app" || l[0].Host != "a.example" || l[0].Proto != "h2" || len(l[0].Matches) != 0 || len(l[1].Matches) != 1 {
		t.Errorf("%+v", l)
	}
	b, _ := json.Marshal(l[0])
	if !strings.HasPrefix(string(b), `{"id":`) || !strings.Contains(string(b), `"app":{"id":"app"}`) || strings.Contains(string(b), "client") {
		t.Errorf("what the apps get: %s", b)
	}
}
