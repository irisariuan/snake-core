package tryrule

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/parsed"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

// kept is a hub with one request in it, which went through rules.
func kept(t *testing.T, lines ...string) (*inspect.Hub, uint64) {
	t.Helper()
	h := &inspect.Hub{KeepAll: true}
	h.SetContent(true)
	t.Cleanup(func() { h.SetContent(false) })
	var rules []*content.Rule
	for _, a := range sitelist.Compile(nil, lines).Actions {
		rules = append(rules, a.Rules...)
	}
	x := inspect.Begin(inspect.Options{Hub: h, Host: "www.example.com", Proto: "h2", Rules: rules})
	u, _ := url.Parse("/api/user?id=7")
	req := &http.Request{Method: "POST", URL: u, Header: http.Header{"Content-Type": {"application/json"}, "X-Token": {"abc"}},
		Body: io.NopCloser(strings.NewReader(`{"ask":"name"}`)), ContentLength: 14}
	blocked := x.Request(req, "www.example.com")
	if b, ok := req.Body.(*inspect.Taken); ok {
		b.Take()
		_ = b.Close()
	} else if _, err := io.Copy(io.Discard, req.Body); err != nil {
		blocked = true
	}
	if !blocked {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = io.WriteString(z, `{"name":"Ann","ads":[1,2]}`)
		_ = z.Close()
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, Body: io.NopCloser(&b), ContentLength: int64(b.Len())}
		if !x.Response(resp, "www.example.com") {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
		_ = resp.Body.Close()
	}
	x.Finish(nil)
	return h, h.Has(nil)[0]
}

func draw(cs []parsed.Change) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.Of + " " + c.Part + ":")
		for _, l := range c.Lines {
			if l.Kind == "old" || l.Kind == "new" {
				b.WriteString(map[string]string{"old": " -", "new": " +"}[l.Kind])
				for _, p := range l.Pieces {
					b.WriteString(p.Text)
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestTry(t *testing.T) {
	h, id := kept(t)
	before := h.Counters()
	for _, c := range []struct {
		lines  string // one below the other
		states string
		want   string
	}{
		{"example.com", "opens", ""},
		{"other.com\nexample.com\n!bank.example\n# x\nnonsense:", "other opens other blank wrong", ""},
		{"replace:example.com;field:name;to:Bob", "matched", "answer body: -  \"name\": \"Ann\", +  \"name\": \"Bob\",\n"},
		{"replace:example.com/other;field:name;to:Bob", "other", ""},
		{"replace[method=GET]:example.com;field:name;to:Bob\nremove:example.com;text:Zoe", "other none", ""},
		{"drop:example.com/api\nremove:example.com;field:ads", "matched unreached", "blocked upload"},
		{"drop[in=upload]:example.com;text:ask", "matched", "blocked upload"},
		{"drop:example.com;text:Ann", "matched", "blocked download"},
		{"drop[status=2xx]:example.com", "matched", "blocked download"},
		{"drop[status=404]:example.com", "other", ""},
		{"header:example.com;set:\"X-Token: new\"\nheader[in=download]:example.com;add:\"X-A: 1\"", "matched matched", "request headers: -x-token: abc +x-token: new\nanswer headers: +x-a: 1\n"},
		{"replace[part=url]:example.com;text:id=7;to:id=8", "matched", "request address: -https://www.example.com/api/user?id=7 +https://www.example.com/api/user?id=8\n"},
		{"replace[in=upload]:example.com;text:name;to:age", "matched", "request body: -  \"ask\": \"name\" +  \"ask\": \"age\"\n"},
		{"fake[status=404;delay=1m]:example.com;body:gone", "matched", "faked"},
		{"slow[delay=1m;speed=100B]:example.com", "matched", ""},
		{`drop[param="id=7"]:example.com`, "matched", "blocked upload"},
		{`drop[param="id=8"]:example.com`, "other", ""},
		{`drop[reqheader="X-Token: abc"]:example.com` + "\n" + `drop[reqheader="X-Token: x"]:example.com`, "matched other", "blocked upload"},
		{`drop[respheader="Content-Type: application/*"]:example.com`, "matched", "blocked download"},
		{`drop[respheader="Content-Type: text/*"]:example.com`, "other", ""},
		{"extension:example.com;run:mine", "untried", ""},
		{"drop[part=message]:example.com;text:x", "untried", ""},
		{"drop[app=curl]:example.com", "other_app", ""},
		{"drop[app=safari]:example.com", "matched", "blocked upload"},
		{"!example.com\ndrop:example.com/api", "leaves none", "not opened"},
		{"drop:*;text:Ann", "none", "not opened"},
		{"example.com\ndrop:*;text:Ann", "opens matched", "blocked download"},
	} {
		r, err := Try(h, id, Options{Lines: strings.Split(c.lines, "\n"), Most: 1 << 20, Covers: func(a []string) bool { return a[0] == "safari" }})
		if err != nil {
			t.Fatal(err)
		}
		var states []string
		for _, l := range r.Lines {
			states = append(states, l.State)
		}
		got := draw(r.Changes)
		switch {
		case !r.Opened:
			if got = "not opened"; len(r.Changes) > 0 {
				t.Error("changed")
			}
		case r.Blocked != "":
			got = "blocked " + r.Blocked
		case r.Faked:
			if !strings.Contains(got, "-200 +404") || !strings.Contains(got, "+gone") {
				t.Error(got)
			}
			got = "faked"
		}
		if s := strings.Join(states, " "); s != c.states || got != c.want && !(c.want == "" && got == "not opened") {
			t.Errorf("%s:\n%s\n%s", c.lines, s, got)
		}
	}
	if h.Counters() != before || len(h.Has(nil)) != 1 {
		t.Error("it was counted")
	}
}

// What rules changed then does not count: a rule is tried on what came.
func TestTryOnWhatCame(t *testing.T) {
	lines := []string{"replace:example.com;field:name;to:Bob", `header:example.com;set:"X-Token: new"`, "replace[part=url]:example.com;text:id=7;to:id=8",
		"replace[in=upload]:example.com;text:name;to:age"}
	h, id := kept(t, lines...)
	ev, _ := h.Event(id)
	if !ev.Compares || !strings.Contains(ev.RespBody, "Bob") {
		t.Fatalf("%+v", ev)
	}
	want := draw(parsed.Changes(ev))
	r, err := Try(h, id, Options{Lines: lines, Most: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if got := draw(r.Changes); got != want || strings.Count(want, "\n") != 4 {
		t.Errorf("%s\nand\n%s", got, want)
	}
	r, _ = Try(h, id, Options{Lines: []string{"record:example.com;text:Ann", "record:example.com;text:id=7", "record:example.com;text:Bob"}, Most: 1 << 20})
	if r.Lines[0].State != Matched || r.Lines[1].State != Matched || r.Lines[2].State != None || r.Changes != nil {
		t.Errorf("%+v", r)
	}
}

func TestTryWithoutAnswer(t *testing.T) {
	for _, line := range []string{"drop[in=upload]:example.com;text:ask", "drop:example.com"} {
		h, id := kept(t, line)
		r, err := Try(h, id, Options{Lines: []string{"replace:example.com;text:Ann;to:Bob", "drop:example.com;text:name", "fake:example.com;body:x"}, Most: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if !r.NoAnswer || r.Lines[0].State != Untried || r.Lines[1].State != Matched {
			t.Errorf("%s: %+v", line, r)
		}
	}
}

// A proxy gives a request without User-Agent an empty one: a condition does
// not see it, as in real traffic.
func TestTryWithoutUserAgent(t *testing.T) {
	h := &inspect.Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	x := inspect.Begin(inspect.Options{Hub: h, Host: "www.example.com", Proto: "h2"})
	u, _ := url.Parse("/")
	x.Request(&http.Request{Method: "GET", URL: u, Header: http.Header{"User-Agent": {""}, "X-Token": {"abc"}}, Body: http.NoBody}, "www.example.com")
	x.Finish(nil)
	r, err := Try(h, h.Has(nil)[0], Options{Lines: []string{`drop[reqheader="User-Agent"]:example.com`, `drop[reqheader="X-Token"]:example.com`}, Most: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines[0].State != Other || r.Lines[1].State != Matched {
		t.Errorf("%+v", r.Lines)
	}
}

func TestTryRewrite(t *testing.T) {
	h, id := kept(t)
	r, err := Try(h, id, Options{Lines: []string{"rewrite:example.com/api;to:/v2"}, Most: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines[0].State != Matched || !strings.Contains(draw(r.Changes), "request address: -https://www.example.com/api/user?id=7 +https://www.example.com/v2/user?id=7") {
		t.Errorf("%+v\n%s", r, draw(r.Changes))
	}
}

func TestTryRewriteElsewhere(t *testing.T) {
	h, id := kept(t)
	r, err := Try(h, id, Options{Lines: []string{"rewrite:example.com/api;to:example.net/v2", "header:example.com;set:\"X-Token: new\""}, Most: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if s := draw(r.Changes); r.Lines[0].State != Matched || !strings.Contains(s, "+https://example.net/v2/user?id=7") || !strings.Contains(s, "-x-token: abc") || !strings.Contains(s, "+x-token: new") {
		t.Errorf("%+v\n%s", r, s)
	}
}

func TestTryContentRules(t *testing.T) {
	h, id := kept(t)
	c, err := content.Rule{Index: 2, Direction: content.Download, Where: content.Body, Pattern: "ann", Action: content.Replace, Replace: "Eve"}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Try(h, id, Options{Content: []*content.Rule{c}, Count: 3, Lines: []string{"replace:example.com;text:Eve;to:Bob"}, Most: 1 << 20})
	if err != nil || r.Content[1].State != Matched || r.Content[0].State != Other || r.Lines[0].State != Matched || !strings.Contains(draw(r.Changes), `"Bob"`) {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := Try(h, id+1, Options{}); err != inspect.ErrGone {
		t.Error(err)
	}
}

// A long text in place of each letter is more than there is room for.
func TestTryGrowing(t *testing.T) {
	h, id := kept(t)
	for _, c := range []struct {
		line    string
		long    bool
		changes int
	}{
		{"replace:example.com;text:a;to:" + strings.Repeat("x", 3000), true, 1},
		{`replace[regex=true]:example.com;text:"[a-z]+";to:"` + strings.Repeat("$0", 2000) + `"`, true, 0},
		{"replace:example.com;text:Ann;to:Bob", false, 1},
	} {
		r, err := Try(h, id, Options{Lines: []string{c.line}, Most: 4000})
		if err != nil {
			t.Fatal(err)
		}
		if r.Long != c.long || len(r.Changes) != c.changes || r.Lines[0].State != Matched {
			t.Errorf("%.40s: %+v", c.line, r)
		}
		for _, x := range r.Changes {
			if s := draw([]parsed.Change{x}); len(s) > 9000 {
				t.Error(len(s))
			}
		}
	}
}

// What counts is what is written, over all documents of a body.
func TestTryRoom(t *testing.T) {
	for _, c := range []struct {
		line, body string
		long       bool
	}{
		{"append:example.com;field:$;value:" + strings.Repeat("x", 500), strings.Repeat("[]\n", 100), true},
		{"append:example.com;field:$;value:x", strings.Repeat("[]\n", 100), false},
		{`replace[regex=true]:example.com;text:"(\d+)-(\d+)-(\d+)( some words)";to:"$3.$2.$1$4"`, strings.Repeat("2024-11-12 some words\n", 170), false},
	} {
		h := &inspect.Hub{KeepAll: true}
		h.SetContent(true)
		x := inspect.Begin(inspect.Options{Hub: h, Host: "example.com"})
		req := &http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: http.Header{}, Body: http.NoBody}
		x.Request(req, "example.com")
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(c.body)), ContentLength: int64(len(c.body))}
		x.Response(resp, "example.com")
		_, _ = io.Copy(io.Discard, resp.Body)
		x.Finish(nil)
		r, err := Try(h, h.Has(nil)[0], Options{Lines: []string{c.line}, Most: 4000})
		if err != nil || r.Long != c.long || r.Lines[0].State != Matched {
			t.Errorf("%.60s: %v %v %+v", c.line, err, r.Long, r.Lines)
		}
		h.SetContent(false)
	}
}

func TestTryPlain(t *testing.T) {
	h := &inspect.Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	x := inspect.Begin(inspect.Options{Hub: h, Host: "a.test", Proto: "http/1.1", Plain: true})
	u, _ := url.Parse("/ads")
	x.Request(&http.Request{Method: "GET", URL: u, Header: http.Header{}, Body: http.NoBody}, "a.test")
	x.Finish(nil)
	id := h.Has(nil)[0]
	for line, blocked := range map[string]string{`drop[part=url]:a.test;text:"http://a.test/ads"`: "upload", `drop[part=url]:a.test;text:"https://a.test/ads"`: ""} {
		r, err := Try(h, id, Options{Lines: []string{line}, Most: 1 << 20})
		if err != nil || r.Blocked != blocked {
			t.Errorf("%s: %+v %v", line, r, err)
		}
	}
}

func TestTryProtobuf(t *testing.T) {
	h := &inspect.Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	x := inspect.Begin(inspect.Options{Hub: h, Host: "www.example.com", Proto: "h2"})
	u, _ := url.Parse("/a")
	head := http.Header{"Content-Type": {"application/grpc"}}
	const body = "\x00\x00\x00\x00\x07\x0a\x05snake"
	req := &http.Request{Method: "POST", URL: u, Header: head.Clone(), Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
	x.Request(req, "www.example.com")
	_, _ = io.Copy(io.Discard, req.Body)
	resp := &http.Response{StatusCode: 200, Header: head.Clone(), Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
	x.Response(resp, "www.example.com")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	x.Finish(nil)
	for _, c := range []struct{ line, state, want string }{
		{"replace[in=upload]:example.com;field:1;to:bird", Matched, "request body: -1: \"snake\" +1: \"bird\"\n"},
		{"remove[in=download]:example.com;field:1", Matched, "answer body: -1: \"snake\" -\n"},
		{"replace:example.com;field:2;to:bird", None, ""},
		{"replace:example.com;text:snake;to:bird", None, ""},
	} {
		r, err := Try(h, h.Has(nil)[0], Options{Lines: []string{c.line}, Most: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if got := draw(r.Changes); r.Lines[0].State != c.state || got != c.want {
			t.Errorf("%s: %+v\n%s", c.line, r.Lines, got)
		}
	}
}

func TestTryHiss(t *testing.T) {
	h, id := kept(t)
	for _, c := range []struct {
		lines  string // below "@rules 2"
		states string
		want   string
	}{
		{"example.com\nother.com\n\n# x", "opens other blank blank", ""},
		{"example.com\n!www.example.com", "opens leaves", "not opened"},
		{"*", "opens", ""},
		{"example.com/api -> drop", "matched", "blocked upload"},
		{"example.com and method == GET -> drop", "other", ""},
		{"example.com and response_body contains \"Ann\" -> drop", "matched", "blocked download"},
		{"example.com -> set_field(\"name\", \"Bob\")", "matched", "answer body: -  \"name\": \"Ann\", +  \"name\": \"Bob\",\n"},
		{"example.com -> dorp", "wrong", "not opened"},
	} {
		r, err := Try(h, id, Options{Lines: strings.Split("@rules 2\n"+c.lines, "\n"), Most: 1 << 20, Covers: func([]string) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		var states []string
		for _, l := range r.Lines[1:] {
			states = append(states, l.State)
		}
		got := draw(r.Changes)
		if !r.Opened {
			got = "not opened"
		} else if r.Blocked != "" {
			got = "blocked " + r.Blocked
		}
		if s := strings.Join(states, " "); s != c.states || got != c.want {
			t.Errorf("%s:\n%s\n%s", c.lines, s, got)
		}
	}
}

// Functions of extensions are asked, and have no answer where that is not allowed.
func TestTryHissExtension(t *testing.T) {
	h, id := kept(t)
	lines := []string{"@rules 2.1", "@place mitm", "use bad from extension \"Kids\"", "example.com and bad() -> drop", "example.com"}
	o := Options{Lines: lines, Most: 1 << 20, Covers: func([]string) bool { return true }, Extensions: func(string) ([]*hiss.Declared, bool) {
		d, _ := hiss.Declare("bad(): boolean", false)
		return []*hiss.Declared{d}, true
	}}
	if r, err := Try(h, id, o); err != nil || !r.Opened || r.Blocked != "" {
		t.Errorf("%+v %v", r, err)
	}
	o.Call = func(*hiss.Call) ruleset.Told { return ruleset.Told{Value: hiss.Yes(true)} }
	if r, err := Try(h, id, o); err != nil || r.Blocked != "upload" || r.Lines[3].State != Matched {
		t.Errorf("%+v %v", r, err)
	}
}
