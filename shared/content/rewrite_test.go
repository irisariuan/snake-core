package content

import (
	"net/http"
	"net/url"
	"testing"
)

func TestRewrite(t *testing.T) {
	for _, c := range [][4]string{
		{"/v1", "/v2", "/v1/a%2Fb?x=/v1", "/v2/a%2Fb?x=/v1"},
		{"/v1", "/v2", "/v1", "/v2"},
		{"/v1", "/v2", "/v1/", "/v2/"},
		{"/v1", "/v2", "/v10", ""},
		{"/v1", "/v2", "/%76%31/c", "/v2/c"},
		{"/é", "/ü", "/%C3%A9/c", "/%C3%BC/c"},
		{"/a/b", "/x", "/a%2Fb/c", "/x/c"},
		{"/v1*", "/v2*", "/v1x?", "/v2x?"},
		{"", "/new", "/a?b", "/new/a?b"},
		{"", "/new", "", "/new/"},
		{"/v1", "", "/v1", "/"},
		{"/v1", "", "/v1?a=1", "/?a=1"},
		{"/v1", "", "/v1/a", "/a"},
		{"/v1/*", "/*", "/v1/a", "/a"},
		{"/v1", "/v2", "*", ""},
		{"/v1", "", "/v1%2Fa", "/a"},
		{"/v1", "", "/v1%2f@b.test/x", "/@b.test/x"},
		{"/v1", "/v2", "/v1%2fa", "/v2/a"},
		{"/v1", "", "/v1//b.test/a", "/b.test/a"},
		{"/v1/*", "/*", "/v1///a", "/a"},
	} {
		r, err := Rule{Path: c[0], Into: &c[1], Action: Replace, Where: URL, Direction: Upload}.Compile()
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse("https://a.test" + c[2])
		if c[2] == "*" {
			u, err = &url.URL{Path: "*"}, nil
		}
		if err != nil {
			t.Fatal(err)
		}
		before, hits := u.RequestURI(), 0
		_, blocked := EditURL([]*Rule{r}, u, "a.test", func(*Rule) { hits++ })
		want, n := c[3], 1
		if want == "" {
			want, n = before, 0
		}
		if got := u.RequestURI(); got != want || hits != n || blocked {
			t.Errorf("%q: %s, %d hits", c, got, hits)
		}
	}
}

func TestRewriteElsewhere(t *testing.T) {
	into := "/v2"
	r := &Rule{Host: func(n string) bool { return n == "a.test" }, Path: "/v1", Into: &into, Site: "b.test", Action: Replace, Where: URL, Direction: Upload}
	u, _ := url.Parse("https://a.test/v1/x?id=1")
	led, _ := EditURL([]*Rule{r}, u, "a.test", func(*Rule) {})
	if led != r || u.RequestURI() != "/v2/x?id=1" {
		t.Fatalf("%v %s", led, u)
	}
	if v, _ := url.Parse("/v1"); func() bool { led, _ := EditURL([]*Rule{r}, v, "b.test", func(*Rule) {}); return led != nil }() {
		t.Error("it was there already")
	}
	h := http.Header{"Cookie": {"a=1"}, "Authorization": {"x"}, "X-Api-Key": {"k"}, "X-Any": {"Bearer abc"}, "Sec-Websocket-Key": {"k"}, "Accept": {"*/*"},
		"Origin": {"https://a.test"}, "Referer": {"https://a.test/secret"}}
	r.Depart(h, "a.test")
	if len(h) != 4 || h.Get("Origin") != "https://b.test" || h.Get("Referer") != "https://b.test/" || h.Get("Accept") == "" || h.Get("Sec-Websocket-Key") == "" {
		t.Errorf("sent %v", h)
	}
	h = http.Header{"Sec-Websocket-Protocol": {"chat, bearer, abc"}, "Sec-Session-Token": {"x"}, "Sec-Fetch-Mode": {"cors"}}
	if r.Depart(h, "a.test"); len(h) != 1 || h.Get("Sec-Fetch-Mode") == "" {
		t.Errorf("sent %v", h)
	}
	h = http.Header{"Sec-Websocket-Protocol": {"chat"}}
	if r.Depart(h, "a.test"); len(h) != 1 {
		t.Errorf("sent %v", h)
	}
	h = http.Header{"Origin": {"https://c.test"}, "Referer": {"https://c.test/x"}}
	if r.Depart(h, "a.test"); h.Get("Origin") != "https://c.test" || h.Get("Referer") != "https://c.test/x" {
		t.Errorf("sent %v", h)
	}
	for loc, want := range map[string]string{
		"/v2/y?z=1":          "https://a.test/v1/y?z=1",
		"y":                  "https://a.test/v1/y",
		"https://b.test/v2":  "https://a.test/v1",
		"//b.test/v2#a":      "https://a.test/v1#a",
		"/login":             "https://b.test/login",
		"https://c.test/v2":  "https://c.test/v2",
		"http://b.test/v2/x": "http://b.test/v2/x",
	} {
		h := http.Header{"Location": {loc}, "Set-Cookie": {"a=1"}, "Alt-Svc": {"x"}, "Content-Type": {"text/plain"}}
		if r.Arrive(h, u, "https", "a.test"); h.Get("Location") != want || h.Get("Cache-Control") != "no-store" || len(h) != 3 {
			t.Errorf("%s: %v, want %s", loc, h, want)
		}
	}
}
