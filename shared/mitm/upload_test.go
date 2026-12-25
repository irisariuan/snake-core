package mitm

import (
	"errors"
	"io"
	"strings"
	"testing"
)

type closedBody struct {
	io.Reader
	closed bool
}

func (b *closedBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, errors.New("read after close")
	}
	return b.Reader.Read(p)
}

func (b *closedBody) Close() error { b.closed = true; return nil }

// The server closes the body once the site has answered; who looks after its
// end again still finds the end. A body closed before that is a failure.
func TestBodyAfterItsEnd(t *testing.T) {
	b := &toEnd{ReadCloser: &closedBody{Reader: strings.NewReader("x")}}
	if got, err := io.ReadAll(b); string(got) != "x" || err != nil {
		t.Fatalf("%q %v", got, err)
	}
	_ = b.Close()
	if n, err := b.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("after the end: %d %v", n, err)
	}
	b = &toEnd{ReadCloser: &closedBody{Reader: strings.NewReader("x")}}
	_ = b.Close()
	if _, err := b.Read(make([]byte, 1)); err == nil || err == io.EOF {
		t.Errorf("not read to its end: %v", err)
	}
}
