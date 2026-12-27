package inspect

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/sitelist"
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
	set := Compile([]config.ContentRule{site, app, off}, nil)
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
	if s := Compile([]config.ContentRule{off}, nil); s.For(browser, "b.example") != nil {
		t.Error("a rule that is off")
	}
	// Lines of the list of sites come behind the rules.
	set = Compile([]config.ContentRule{off}, sitelist.Compile(nil, []string{"# x", "drop[app=/Applications/Browser.app]:b.example", "drop:other.example"}).Actions)
	if s := set.For(browser, "www.b.example"); s == nil || len(s.Rules) != 1 || s.Rules[0].Index != 3 {
		t.Errorf("%+v", s)
	}
	if set.For(config.App{Path: "/bin/curl"}, "b.example") != nil {
		t.Error("a line for another app")
	}
}

func TestBegin(t *testing.T) {
	h := &Hub{}
	h.After(0) // a viewer
	for _, set := range []*Set{nil, Compile([]config.ContentRule{rule("upload", "headers", "accept", "record", "", false)}, nil)} {
		want := "gzip"
		if set == nil {
			want = "gzip, br" // nothing is read of the answer
		}
		x := Begin(func() *Set { return set }, h, config.App{ID: "app"}, 0, "a.example", "h2", nil)
		req, _ := http.NewRequest("GET", "https://a.example/x", nil)
		req.Header.Set("Accept-Encoding", "gzip, br")
		x.Request(req, "a.example")
		if got := req.Header.Get("Accept-Encoding"); got != want {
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
