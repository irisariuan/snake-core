package content

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestPaths(t *testing.T) {
	for pat, want := range map[string]struct{ yes, no string }{
		"/a/*/b":   {"/a/x/b /a/x/b/c /a/x.y/b/", "/a/b /a/x/y/b /a/x/bc /z/a/x/b"},
		"/a/**/b":  {"/a/x/b /a/x/y/b /a/x/y/b/c /a/b/b", "/a/b /a/x/bc"},
		"/a/*/b*":  {"/a/x/b /a/x/bc /a/x/b/c", "/a/x/y/b"},
		"/*.js":    {"/x.js /x.js/y", "/a/x.js /x.json"},
		"/**.js":   {"/x.js /a/b/x.js", "/a/x.json"},
		"/v*/user": {"/v1/user /v/user/7", "/v1/users /v1/a/user"},
		"/a/*":     {"/a/ /a/b/c", "/a /ab"},
		"/a":       {"/a /a/b", "/ab"},
	} {
		r, err := Rule{Path: pat, Host: func(string) bool { return true }, Where: Whole}.Compile()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range strings.Fields(want.yes) {
			if !r.CoversPath("a.test", p) {
				t.Errorf("%s does not have %s", pat, p)
			}
		}
		for _, p := range strings.Fields(want.no) {
			if r.CoversPath("a.test", p) {
				t.Errorf("%s has %s", pat, p)
			}
		}
	}
}

func TestRewriteStars(t *testing.T) {
	for _, c := range [][4]string{
		{"/a/*/b", "/c/*/d", "/a/x%2Dy/b/z%2Fz?q=1", "/c/x%2Dy/d/z%2Fz?q=1"},
		{"/a/*/b", "/c", "/a/x/b/z", "/c/z"},
		{"/*/b/**/c*", "/n/*/**/m*", "/1/b/2/3/cd", "/n/1/2/3/md"},
		{"/é/*/b", "/ü/*/x", "/%C3%A9/%C3%A9/b", "/%C3%BC/%C3%A9/x"},
		{"/a/*/b", "/*/b", "/a//b", "/b"},
		{"/a/*/b", "/c/*", "/a/b", ""},
		{"/a*/b", "/c/*/d", "/a../b/s", ""},
		{"/a*/b", "/c/*/d", "/a%2e%2E/b/s", ""},
	} {
		r, err := Rule{Path: c[0], Into: &c[1], Action: Replace}.Compile()
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse("https://a.test" + c[2])
		ok := r.rewrite(u, "a.test")
		if got := u.RequestURI(); ok != (c[3] != "") || ok && got != c[3] {
			t.Errorf("%s to %s: %s became %s (%v)", c[0], c[1], c[2], got, ok)
		}
	}
	for into, want := range map[string]string{"/c/*/d": "https://a.test/a/y/b/z", "/c": "https://b.test/c/y/d/z"} {
		r, err := Rule{Path: "/a/*/b", Into: &into, Site: "b.test", Action: Replace}.Compile()
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{"Location": {"/c/y/d/z"}}
		r.Arrive(h, &url.URL{Path: "/c/x/d"}, "https", "a.test")
		if got := h.Get("Location"); got != want {
			t.Errorf("%s: the answer leads to %s", into, got)
		}
	}
}

// What would not lead to the same page again keeps the other site's address.
func TestArriveSamePage(t *testing.T) {
	into := "/c/**/d"
	r, err := Rule{Path: "/a/**/b", Into: &into, Site: "b.test", Action: Replace}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[string]string{"/c/p/q/d": "https://a.test/a/p/q/b", "/c/p/b/q/d": "https://b.test/c/p/b/q/d"} {
		h := http.Header{"Location": {at}}
		r.Arrive(h, &url.URL{Path: "/c/x/d"}, "https", "a.test")
		if got := h.Get("Location"); got != want {
			t.Errorf("%s: %s", at, got)
		}
	}
}
