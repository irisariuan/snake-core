package sitelist

import (
	"strings"
	"testing"
)

func TestMakeSite(t *testing.T) {
	long := "/a/" + strings.Repeat("b", 600)
	for _, c := range []struct {
		path, want string
		wider      bool
	}{
		{"/", "x.com", true}, {"", "x.com", true},
		{"/api/user", "x.com/api/user", false},
		{"/a%3Bb;c", "x.com/a%3Bb%3Bc", false},
		{"/a%23b", "x.com/a*", true},
		{"/my%20file/x", "x.com/my*", true},
		{"/a*b", "x.com/a*", true},
		{"/%20x", "x.com", true},
		{"/caf%C3%A9", "x.com/caf%C3%A9", false},
		{"/100%25", "x.com/100%25", false},
		{long, "x.com/a/*", true},
		{"/" + strings.Repeat("b", 600), "x.com", true},
	} {
		site, wider := Make{Host: "X.com", Path: c.path}.Site()
		if site != c.want || wider != c.wider {
			t.Errorf("%.40s: %q %v", c.path, site, wider)
		}
		line, err := Make{Do: "block", Host: "x.com", Path: c.path}.Line()
		if err != nil {
			t.Errorf("%.40s: %q %v", c.path, line, err)
			continue
		}
		l, _ := Read(line)
		p := c.path
		if p == "" {
			p = "/"
		}
		if !l.Action.Rules[0].CoversPath("x.com", unescaped(p)) {
			t.Errorf("%q is not for %.40s", line, p)
		}
	}
}

func unescaped(p string) string {
	r := strings.NewReplacer("%3B", ";", "%23", "#", "%20", " ", "%C3%A9", "é", "%25", "%")
	return r.Replace(p)
}

func TestMakeLine(t *testing.T) {
	for _, c := range []struct {
		m    Make
		want string // "!": an error
	}{
		{Make{Do: "block"}, "drop:x.com/api"},
		{Make{Do: "block", Whole: true, Method: "POST"}, "drop[method=POST]:x.com"},
		{Make{Do: "change", What: "text", In: "download", Part: "body", Find: "old one", To: "new"}, `replace[in=download;part=body]:x.com/api;text:"old one";to:new`},
		{Make{Do: "change", What: "text", In: "upload", Part: "url", Find: "id=1", Remove: true}, `remove[in=upload;part=url]:x.com/api;text:id=1`},
		{Make{Do: "change", What: "header", In: "upload", Name: "User-Agent", To: "Test"}, `header[in=upload]:x.com/api;set:"User-Agent: Test"`},
		{Make{Do: "change", What: "header", In: "download", Name: "Set-Cookie", Remove: true}, `header[in=download]:x.com/api;delete:Set-Cookie`},
		{Make{Do: "change", What: "field", In: "download", Find: "user.age", To: "5"}, `replace[in=download]:x.com/api;field:user.age;to:5`},
		{Make{Do: "change", What: "field", In: "download", Find: "user.age", To: `"5"`}, `replace[in=download]:x.com/api;field:user.age;to:"5"`},
		{Make{Do: "change", What: "field", In: "download", Find: "ads", Remove: true}, `remove[in=download]:x.com/api;field:ads`},
		{Make{Do: "fake"}, "fake:x.com/api"},
		{Make{Do: "change", What: "text", In: "download", Find: "a;b # c", To: "x\ny"}, `replace[in=download]:x.com/api;text:"a;b # c";to:"x\ny"`},
		{Make{Do: "change", What: "text", In: "download", Find: "a"}, "!"},
		{Make{Do: "change", What: "header", In: "upload", Name: "Host", To: "y.com"}, "!"},
		{Make{Do: "change", What: "header", In: "upload", Name: "X", To: "a\r\nY: b"}, "!"},
		{Make{Do: "change", What: "text", In: "download", Part: "url", Find: "a", To: "b"}, "!"},
		{Make{}, "!"},
	} {
		c.m.Host, c.m.Path = "x.com", "/api"
		got, err := c.m.Line()
		if (err != nil) != (c.want == "!") || err == nil && got != c.want {
			t.Errorf("%+v: %s %v", c.m, got, err)
		}
	}
	// What a value means is kept.
	for v, want := range map[string]string{"5": "5", `"5"`: `"5"`, "Bob": `"Bob"`, `{"a": 1}`: `{"a":1}`, "a b": `"a b"`, "true": "true", `"true"`: `"true"`} {
		line, err := Make{Do: "change", What: "field", In: "download", Host: "x.com", Find: "a", To: v}.Line()
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		l, _ := Read(line)
		if got := l.Action.Rules[0].Replace; got != want && strings.ReplaceAll(got, " ", "") != want {
			t.Errorf("%s: %s put %s", v, line, got)
		}
	}
	// An address has no line of its own.
	if _, err := (Make{Do: "block", Host: "192.0.2.1", Path: "/"}).Line(); err == nil {
		t.Error("an address was taken")
	}
}
