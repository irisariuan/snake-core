package browserlink

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func framed(msgs ...string) *bytes.Buffer {
	var b bytes.Buffer
	for _, m := range msgs {
		write(&b, []byte(m))
	}
	return &b
}

func unframed(t *testing.T, b *bytes.Buffer) (out []string) {
	t.Helper()
	for b.Len() > 0 {
		m, err := read(b)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(m))
	}
	return out
}

func TestRun(t *testing.T) {
	var asked []string
	code, reply := 200, `{"offline":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		asked = append(asked, r.Method+" "+r.URL.String()+" "+strings.TrimSpace(string(b)))
		w.WriteHeader(code)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	dial := func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	one := func(msg string) string {
		t.Helper()
		var out bytes.Buffer
		if err := Run(framed(msg), &out, "/Applications/B.app", dial); err != nil {
			t.Fatal(err)
		}
		return strings.Join(unframed(t, &out), "|")
	}
	if got := one(`{"id":7,"ask":{"do":"site","APP":"/evil","app":"/evil","u":"?a&b"}}`); got != `{"id":7,"view":{"offline":true}}` {
		t.Error(got)
	}
	if want := `POST /v1/browser {"app":"/Applications/B.app","do":"site","u":"?a&b"}`; len(asked) != 1 || asked[0] != want {
		t.Errorf("asked %q", asked)
	}
	for c, want := range map[int]string{503: `"code":"off"`, 404: `"code":"old"`, 400: `"code":"refused","error":"no such thing"`} {
		code, reply = c, `{"error":"no such thing"}`
		if got := one(`{"id":1,"ask":{}}`); !strings.Contains(got, want) || !strings.Contains(got, `"id":1`) {
			t.Errorf("%d: %s", c, got)
		}
	}
	asked = nil
	for _, bad := range []string{`{"id":1}`, `[]`, `x`, `{"id":1,"ask":"y"}`} {
		if got := one(bad); !strings.Contains(got, `"code":"refused"`) {
			t.Errorf("%s: %s", bad, got)
		}
	}
	if len(asked) != 0 {
		t.Errorf("a message that cannot be read reached the helper: %q", asked)
	}
	dial = func(context.Context) (net.Conn, error) { return nil, errors.New("no") }
	if got := one(`{"id":2,"ask":{}}`); !strings.Contains(got, `"code":"helper"`) {
		t.Error(got)
	}
}

// The browser went away, in the middle of a message too, or sends nonsense.
func TestRunEnds(t *testing.T) {
	if err := Run(framed(), io.Discard, "", nil); err != nil {
		t.Error(err)
	}
	b := framed(`{"id":1}`)
	b.Truncate(b.Len() - 2)
	if err := Run(b, io.Discard, "", nil); err == nil {
		t.Error("half a message was taken")
	}
	if err := Run(bytes.NewReader(binary.NativeEndian.AppendUint32(nil, 1<<30)), io.Discard, "", nil); err == nil {
		t.Error("a message of a gigabyte was taken")
	}
}

func TestStarted(t *testing.T) {
	for _, a := range [][]string{{"chrome-extension://abc/"}, {"chrome-extension://abc/", "--parent-window=1"}, {"/x/com.ariuan.snake.json", FirefoxID}} {
		if !Started(a) {
			t.Error(a)
		}
	}
	for _, a := range [][]string{nil, {"status"}, {"config", "a.json"}, {"import", FirefoxID}, {"a.json", "other@x"}} {
		if Started(a) {
			t.Error(a)
		}
	}
}
