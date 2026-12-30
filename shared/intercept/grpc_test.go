package intercept

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// A gRPC call is edited both ways, and keeps the trailers that say how it
// went. One that goes on as a stream is passed on as it is.
func TestGRPCEdited(t *testing.T) {
	hub := &inspect.Hub{}
	hub.SetContent(true)
	hub.After(0)
	c := relayFixture(t, "h2", nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		if r.URL.Path == "/stream" {
			for b := make([]byte, 7); ; {
				if _, err := io.ReadFull(r.Body, b); err != nil {
					return
				}
				_, _ = w.Write(b)
				w.(http.Flusher).Flush()
			}
		}
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	if err := hub.Hold([]string{"site.test"}, inspect.HoldBoth); err != nil {
		t.Fatal(err)
	}
	call := func(path string, body io.Reader) (*http.Response, error) {
		req, _ := http.NewRequest("POST", "https://site.test"+path, body)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
		return c.Do(req)
	}
	waits := func(answer bool) uint64 {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			for _, e := range hub.After(0).Events {
				if !answer && e.Held == inspect.HeldWaiting || answer && e.HeldAnswer == inspect.HeldWaiting {
					return e.ID
				}
			}
		}
		t.Fatal("does not wait")
		return 0
	}
	const five, six, seven = "\x00\x00\x00\x00\x02\x08\x05", "\x00\x00\x00\x00\x02\x08\x06", "\x00\x00\x00\x00\x02\x08\x07"
	type result struct {
		body, status string
		err          error
	}
	done := make(chan result, 1)
	go func() {
		// Of no known length, as gRPC sends them.
		res, err := call("/call", io.MultiReader(strings.NewReader(five)))
		if err != nil {
			done <- result{err: err}
			return
		}
		b, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		done <- result{string(b), res.Trailer.Get("Grpc-Status"), err}
	}()
	id := waits(false)
	d, err := hub.Draft(id)
	if err != nil || d.Body != "1: 5\n" {
		t.Fatalf("%+v %v", d, err)
	}
	d.Body = "1: 6"
	if err := hub.LetGo(id, inspect.Answer{Draft: &d}); err != nil {
		t.Fatal(err)
	}
	r, err := hub.Reply(waits(true))
	if err != nil || r.Body != "1: 6\n" {
		t.Fatalf("%+v %v", r, err)
	}
	r.Body = "1: 7"
	if err := hub.LetReplyGo(id, inspect.ReplyAnswer{Reply: &r}); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r != (result{seven, "0", nil}) {
		t.Fatalf("%+v", r)
	}

	in, w := io.Pipe()
	go func() { _, _ = io.WriteString(w, five) }()
	go func() {
		res, err := call("/stream", in)
		if err != nil {
			done <- result{err: err}
			return
		}
		b := make([]byte, 7)
		_, _ = io.ReadFull(res.Body, b)
		_, _ = io.WriteString(w, six)
		_ = w.Close()
		rest, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		done <- result{string(b) + string(rest), res.Trailer.Get("Grpc-Status"), err}
	}()
	id = waits(false)
	if d, err := hub.Draft(id); err != nil || d.BodyState != inspect.BodyFixed || d.Body != "" {
		t.Fatalf("%+v %v", d, err)
	}
	if err := hub.LetGo(id, inspect.Answer{}); err != nil {
		t.Fatal(err)
	}
	if r, err := hub.Reply(waits(true)); err != nil || r.BodyState != inspect.BodyFixed {
		t.Fatalf("%+v %v", r, err)
	}
	if err := hub.LetReplyGo(id, inspect.ReplyAnswer{}); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r != (result{five + six, "0", nil}) {
		t.Fatalf("%+v", r)
	}
}

// A ;field: line changes each message of a stream as it comes, and the trailers
// stay.
func TestGRPCRules(t *testing.T) {
	c := relayFixture(t, "h2", nil, &inspect.Hub{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		for b := make([]byte, 7); ; {
			if _, err := io.ReadFull(r.Body, b); err != nil {
				return
			}
			_, _ = w.Write(append(b, b...))
			w.(http.Flusher).Flush()
		}
	}), "replace[in=upload]:site.test;field:1;to:6", "append[in=download]:site.test;field:2;value:1")
	in, w := io.Pipe()
	defer w.Close()
	req, _ := http.NewRequest("POST", "https://site.test/stream", in)
	req.Header.Set("Content-Type", "application/grpc")
	go func() { _, _ = io.WriteString(w, "\x00\x00\x00\x00\x02\x08\x05") }()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	const want = "\x00\x00\x00\x00\x04\x08\x06\x10\x01"
	for range 2 { // the second is asked for after the first came back
		b := make([]byte, 2*len(want))
		if _, err := io.ReadFull(res.Body, b); err != nil || string(b) != want+want {
			t.Fatalf("%q %v", b, err)
		}
		go func() { _, _ = io.WriteString(w, "\x00\x00\x00\x00\x02\x08\x07") }()
	}
	b := make([]byte, 2*len(want))
	_, _ = io.ReadFull(res.Body, b)
	_ = w.Close()
	if rest, err := io.ReadAll(res.Body); err != nil || len(rest) != 0 || res.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("%q %v %v", rest, err, res.Trailer)
	}
}
