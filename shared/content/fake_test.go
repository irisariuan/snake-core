package content

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// slowBody goes on until it is closed.
type slowBody struct {
	first  io.Reader
	closed chan struct{}
}

func (b *slowBody) Read(p []byte) (int, error) {
	if n, err := b.first.Read(p); err == nil {
		return n, nil
	}
	return copy(p, "more"), nil
}

func (b *slowBody) Close() error {
	close(b.closed)
	return nil
}

// Nobody reads on in a body whose request a rule answered.
func TestFakeForLetsGo(t *testing.T) {
	r, err := (&Rule{Direction: Upload, Where: Body, Pattern: "id=7", Action: Fake, Fake: &Answer{Status: 200}}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	b := &slowBody{strings.NewReader("id=7"), make(chan struct{})}
	req := &http.Request{Method: "POST", URL: &url.URL{Path: "/"}, Header: http.Header{"Content-Type": {"text/plain"}}, Body: b}
	if hit, err := FakeFor([]*Rule{r}, req, "a.test", "/", false); hit != r || err != nil {
		t.Fatal(hit, err)
	}
	select {
	case <-b.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the body is still being read")
	}
}
