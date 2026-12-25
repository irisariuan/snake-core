package intercept

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// A request waits in the relay, is sent as edited, also when the site has
// closed the connection meanwhile, and one that is stopped never gets there.
func TestHeldInRelay(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		t.Run(proto, func(t *testing.T) {
			var mu sync.Mutex
			var conns []net.Conn
			var got []string
			hub := &inspect.Hub{}
			hub.SetContent(true)
			hub.After(0)
			c := relayFixture(t, proto, nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				conns = append(conns, r.Context().Value(connKey{}).(net.Conn))
				got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
				mu.Unlock()
				io.WriteString(w, "answer")
			}))
			post := func(path string) (string, error) {
				res, err := c.Post("https://site.test"+path, "text/plain", strings.NewReader("one"))
				if err != nil {
					return "", err
				}
				defer res.Body.Close()
				b, err := io.ReadAll(res.Body)
				return string(b), err
			}
			if s, err := post("/first"); s != "answer" || err != nil {
				t.Fatal(s, err)
			}
			if err := hub.Hold([]string{"site.test"}, ""); err != nil {
				t.Fatal(err)
			}
			type result struct {
				s   string
				err error
			}
			start := func(path string) (uint64, chan result) {
				t.Helper()
				done := make(chan result, 1)
				go func() { s, err := post(path); done <- result{s, err} }()
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
					for _, e := range hub.After(0).Events {
						if e.Held == inspect.HeldWaiting && e.Path == path {
							return e.ID, done
						}
					}
				}
				t.Fatal("does not wait")
				return 0, nil
			}
			for i, closed := range []bool{false, true} {
				id, done := start("/held")
				if closed {
					mu.Lock()
					conns[len(conns)-1].Close()
					mu.Unlock()
					time.Sleep(50 * time.Millisecond) // the relay hears of it
				}
				d, err := hub.Draft(id)
				if err != nil {
					t.Fatal(err)
				}
				d.URL, d.Body = "https://site.test/changed", "two"
				if err := hub.LetGo(id, inspect.Answer{Draft: &d}); err != nil {
					t.Fatal(err)
				}
				if r := <-done; r.s != "answer" || r.err != nil {
					t.Fatalf("closed %v: %+v", closed, r)
				}
				mu.Lock()
				if len(got) != i+2 || got[i+1] != "POST /changed two" {
					t.Fatalf("%q", got)
				}
				mu.Unlock()
			}
			id, done := start("/stop")
			if err := hub.LetGo(id, inspect.Answer{Stop: true}); err != nil {
				t.Fatal(err)
			}
			if r := <-done; !strings.Contains(r.s, blockedText) {
				t.Fatalf("%+v", r)
			}
			mu.Lock()
			if len(got) != 3 {
				t.Fatalf("%q", got)
			}
			mu.Unlock()
			// The first request of a connection: the site ends the one it did
			// not get, and the next request works too.
			c.CloseIdleConnections()
			id, done = start("/one")
			hub.LetGo(id, inspect.Answer{})
			if r := <-done; r.s != "answer" {
				t.Fatalf("%+v", r)
			}
			hub.Hold(nil, "")
			if s, err := post("/two"); s != "answer" || err != nil {
				t.Fatal(s, err)
			}
			if err := hub.Hold([]string{"site.test"}, ""); err != nil {
				t.Fatal(err)
			}
			// The same when the first one is stopped.
			c.CloseIdleConnections()
			id, done = start("/one")
			time.Sleep(400 * time.Millisecond)
			hub.LetGo(id, inspect.Answer{Stop: true})
			<-done
			hub.Hold(nil, "")
			if s, err := post("/two"); s != "answer" || err != nil {
				t.Fatal(s, err)
			}
			if err := hub.Hold([]string{"site.test"}, ""); err != nil {
				t.Fatal(err)
			}
			// The app gives up.
			c.Timeout = 100 * time.Millisecond
			_, done = start("/gone")
			if r := <-done; r.err == nil {
				t.Fatal(errors.New("no timeout"))
			}
		})
	}
}

// An answer waits in the relay, reaches the app as edited, also when the site
// has closed the connection meanwhile, and one that is stopped never does.
func TestAnswerHeldInRelay(t *testing.T) {
	for _, proto := range []string{"h2", "http/1.1"} {
		t.Run(proto, func(t *testing.T) {
			var mu sync.Mutex
			var conn net.Conn
			hub := &inspect.Hub{}
			hub.SetContent(true)
			hub.After(0)
			if err := hub.Hold([]string{"site.test"}, inspect.HoldAnswers); err != nil {
				t.Fatal(err)
			}
			c := relayFixture(t, proto, nil, hub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				conn = r.Context().Value(connKey{}).(net.Conn)
				mu.Unlock()
				switch r.URL.Path {
				case "/stream": // it goes on, and is not waited for
					w.Header().Set("Content-Type", "text/event-stream")
					io.WriteString(w, "data: 1\n\n")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				case "/zip":
					w.Header().Set("Content-Encoding", "gzip")
				}
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("Trailer", "X-End")
				if r.URL.Path == "/zip" {
					w.Write(gz("answer"))
				} else {
					io.WriteString(w, "answer")
				}
				w.Header().Set("X-End", "yes")
			}))
			type result struct {
				status  int
				s, last string
				err     error
			}
			start := func(path string) (uint64, chan result) {
				t.Helper()
				done := make(chan result, 1)
				go func() {
					res, err := c.Get("https://site.test" + path)
					if err != nil {
						done <- result{err: err}
						return
					}
					defer res.Body.Close()
					b := make([]byte, 9)
					var n int
					if path == "/stream" {
						n, err = io.ReadFull(res.Body, b)
					} else {
						b, err = io.ReadAll(res.Body)
						n = len(b)
					}
					done <- result{res.StatusCode, string(b[:n]), res.Trailer.Get("X-End"), err}
				}()
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
					for _, e := range hub.After(0).Events {
						if e.HeldAnswer == inspect.HeldWaiting && e.Path == path {
							return e.ID, done
						}
					}
				}
				t.Fatal("does not wait")
				return 0, nil
			}
			end := func(done chan result) result {
				t.Helper()
				select {
				case r := <-done:
					return r
				case <-time.After(5 * time.Second):
					t.Fatal("no answer")
					return result{}
				}
			}
			for _, closed := range []bool{false, true} {
				id, done := start("/zip")
				if closed {
					mu.Lock()
					conn.Close()
					mu.Unlock()
					time.Sleep(50 * time.Millisecond) // the relay hears of it
				}
				a, err := hub.Reply(id)
				if err != nil || a.Body != "answer" {
					t.Fatal(a, err)
				}
				a.Status, a.Body = 503, "changed"
				if err := hub.LetReplyGo(id, inspect.ReplyAnswer{Reply: &a}); err != nil {
					t.Fatal(err)
				}
				if r := end(done); r != (result{503, "changed", "", nil}) {
					t.Fatalf("closed %v: %+v", closed, r)
				}
			}
			id, done := start("/plain")
			hub.LetReplyGo(id, inspect.ReplyAnswer{})
			if r := end(done); r != (result{200, "answer", "yes", nil}) {
				t.Fatalf("%+v", r)
			}
			id, done = start("/stop")
			hub.LetReplyGo(id, inspect.ReplyAnswer{Stop: true})
			if r := end(done); r.err != nil || !strings.Contains(r.s, blockedText) {
				t.Fatalf("%+v", r)
			}
			id, done = start("/stream")
			if a, _ := hub.Reply(id); a.BodyState != inspect.BodyFixed {
				t.Fatalf("%+v", a)
			}
			hub.LetReplyGo(id, inspect.ReplyAnswer{})
			if r := end(done); r.err != nil || r.s != "data: 1\n\n" {
				t.Fatalf("%+v", r)
			}
		})
	}
}
