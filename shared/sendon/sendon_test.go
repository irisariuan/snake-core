package sendon

import (
	"bufio"
	"net"
	"net/http"
	"testing"
)

func TestURL(t *testing.T) {
	for in, want := range map[string]string{
		"/a|b%2Fc/100%":   "http://b.example/a|b%2Fc/100%",
		"//evil/\r\nX: é": "http://b.example//evil/%0D%0AX:%20%C3%A9",
	} {
		if got := URL("http", "b.example", in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := URL("https", "2001:db8::1", "/"); got != "https://[2001:db8::1]/" {
		t.Error(got)
	}
}

func TestAnswer(t *testing.T) {
	near, far := net.Pipe()
	go func() {
		Answer(far, "http", "b.example", "/x")
		far.Close()
	}()
	r, err := http.ReadResponse(bufio.NewReader(near), nil)
	if err != nil || r.StatusCode != 307 || r.Header.Get("Location") != "http://b.example/x" || !r.Close {
		t.Errorf("%+v %v", r, err)
	}
	near.Close()
}
