package content

import (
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
		blocked := EditURL([]*Rule{r}, u, "a.test", func(*Rule) { hits++ })
		want, n := c[3], 1
		if want == "" {
			want, n = before, 0
		}
		if got := u.RequestURI(); got != want || hits != n || blocked {
			t.Errorf("%q: %s, %d hits", c, got, hits)
		}
	}
}
