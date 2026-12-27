package content

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// openBody goes on until it is closed.
type openBody struct {
	first  io.Reader
	closed chan struct{}
}

func (b *openBody) Read(p []byte) (int, error) {
	if n, err := b.first.Read(p); err == nil {
		return n, nil
	}
	return copy(p, "more"), nil
}

func (b *openBody) Close() error {
	close(b.closed)
	return nil
}

// Nobody reads on in a body whose request a rule answered.
func TestFakeForLetsGo(t *testing.T) {
	r, err := (&Rule{Direction: Upload, Where: Body, Pattern: "id=7", Action: Fake, Fake: &Answer{Status: 200}}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	any, err := (&Rule{Direction: Upload, Where: URL, Pattern: "^https?://", Regex: true, Action: Fake, Fake: &Answer{Status: 200, Always: true}}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]*Rule{"id=7": r, "id=8": any} {
		b := &openBody{strings.NewReader(text), make(chan struct{})}
		req := &http.Request{Method: "POST", URL: &url.URL{Path: "/"}, Header: http.Header{"Content-Type": {"text/plain"}}, Body: b}
		if hit, err := FakeFor([]*Rule{r, any}, req, Request{Host: "a.test", Path: "/", Method: req.Method}, false); hit != want || err != nil {
			t.Fatal(text, hit, err)
		}
		select {
		case <-b.closed:
		case <-time.After(5 * time.Second):
			t.Fatal(text, "the body is still being read")
		}
	}
}

// An answer does not grow without end by a long address.
func TestFakeVarsLong(t *testing.T) {
	u, _ := url.Parse("https://example.com/" + strings.Repeat("a", 4000))
	a := &Answer{Status: 200, Vars: true, Body: []byte(strings.Repeat("{url}", 10000))}
	if resp := a.Response(&http.Request{Method: "GET"}, "example.com", u); resp.ContentLength != 50000 {
		t.Error(resp.ContentLength)
	}
}
