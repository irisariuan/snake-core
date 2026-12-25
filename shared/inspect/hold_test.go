package inspect

import (
	"context"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

func held(h *Hub, body string, ctx context.Context) (*Exchange, *http.Request) {
	x := Begin(Options{Hub: h, App: "app", Client: "10.0.0.2", Dst: "192.0.2.1:443", Host: "site.test"})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://site.test/a?b=1", strings.NewReader(body))
	req.Header = http.Header{"Content-Type": {"text/plain"}, "X-A": {"1"}, "Keep-Alive": {"3"}}
	if x.Request(req, "site.test") {
		panic("blocked")
	}
	return x, req
}

type outcome struct {
	stop, waited bool
	err          error
}

// hold has a request wait, and returns its number.
func hold(t *testing.T, h *Hub, x *Exchange, req *http.Request) (uint64, chan outcome) {
	t.Helper()
	out := make(chan outcome, 1)
	go func() {
		stop, waited, err := x.Hold(req, "site.test")
		out <- outcome{stop, waited, err}
	}()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		h.mu.Lock()
		_, ok := h.held[x.ev.ID]
		h.mu.Unlock()
		if ok {
			return x.ev.ID, out
		}
	}
	t.Fatal("does not wait")
	return 0, nil
}

func ended(t *testing.T, out chan outcome) outcome {
	t.Helper()
	select {
	case o := <-out:
		return o
	case <-time.After(5 * time.Second):
		t.Fatal("still waits")
		return outcome{}
	}
}

func holdingHub(t *testing.T) *Hub {
	t.Helper()
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	if err := h.Hold([]string{"site.test"}, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Stop)
	return h
}

func TestHold(t *testing.T) {
	h := holdingHub(t)
	ctx := context.Background()

	x, req := held(h, "one", ctx)
	id, out := hold(t, h, x, req)
	d, err := h.Draft(id)
	if err != nil || d.Method != "POST" || d.URL != "https://site.test/a?b=1" || d.Body != "one" || d.BodyState != "" || d.From != id ||
		strings.Join(d.Headers, "|") != "content-type: text/plain|x-a: 1" {
		t.Fatalf("%v %+v", err, d)
	}
	if o, err := h.Origin(d); err != nil || o.App != "app" || o.Client != "10.0.0.2" || o.Dst != "192.0.2.1:443" || o.Host != "site.test" || o.Remote {
		t.Fatalf("%v %+v", err, o)
	}
	for _, bad := range []Draft{{Method: "GET", URL: "https://other.test/"}, {Method: "GET", URL: "https://site.test:8443/"}, {Method: "G T", URL: d.URL},
		{Method: "GET", URL: d.URL, Headers: []string{"Host: other.test"}}, {Method: "GET", URL: d.URL, Headers: []string{"X: a\nY: b"}}, {Method: "GET", URL: "https://a:b@site.test/"}} {
		if err := h.LetGo(id, Answer{Draft: &bad}); err == nil {
			t.Fatalf("taken: %+v", bad)
		}
	}
	d.Method, d.URL, d.Body, d.Headers = "PUT", "https://site.test/c", "three", []string{"Content-Type: text/plain", "x-b: 2"}
	if err := h.LetGo(id, Answer{Draft: &d}); err != nil {
		t.Fatal(err)
	}
	if o := ended(t, out); o != (outcome{waited: true}) {
		t.Fatalf("%+v", o)
	}
	b, _ := io.ReadAll(req.Body)
	if req.Method != "PUT" || req.URL.String() != "https://site.test/c" || string(b) != "three" || req.ContentLength != 5 ||
		req.Header.Get("X-A") != "" || req.Header.Get("X-B") != "2" || req.Header.Get("Keep-Alive") != "3" {
		t.Fatalf("%+v %s", req, b)
	}
	// Rules go by what the person asked for.
	if q := x.asked("site.test", 0); q.Path != "/c" || len(q.Query) != 0 || q.Header.Get("X-A") != "" || q.Header.Get("X-B") != "2" || q.Header["User-Agent"] != nil {
		t.Fatalf("%+v", q)
	}
	if ev, _ := h.Event(id); ev.Held != HeldChanged || ev.Path != "/c" || ev.ReqBody != "three" || !ev.Edited {
		t.Fatalf("%+v", ev)
	}
	if err := h.LetGo(id, Answer{}); err == nil {
		t.Fatal("answered twice")
	}

	// What a rule changed and the person left alone stays as the app sent it.
	x, req = held(h, "one", ctx)
	x.sent = http.Header{"X-A": {"app"}}
	id, out = hold(t, h, x, req)
	d, _ = h.Draft(id)
	d.Headers = append(d.Headers, "x-b: 2")
	h.LetGo(id, Answer{Draft: &d})
	ended(t, out)
	if x.sent.Get("X-A") != "app" || x.sent.Get("X-B") != "2" || req.Header.Get("X-A") != "1" {
		t.Fatalf("%v", x.sent)
	}

	x, req = held(h, "one", ctx)
	id, out = hold(t, h, x, req)
	h.LetGo(id, Answer{Stop: true})
	if o := ended(t, out); !o.stop {
		t.Fatalf("%+v", o)
	}
	if ev, _ := h.Event(id); ev.Held != HeldStopped || ev.Blocked == "" {
		t.Fatalf("%+v", ev)
	}

	// Of a compressed body only the rest can be changed.
	x, req = held(h, "\x1f\x8b", ctx)
	req.Header.Set("Content-Encoding", "gzip")
	id, out = hold(t, h, x, req)
	d, _ = h.Draft(id)
	if d.BodyState != BodyFixed {
		t.Fatalf("%+v", d)
	}
	d.Body = "x"
	if h.LetGo(id, Answer{Draft: &d}) == nil {
		t.Fatal("taken")
	}
	d.Body, d.URL = "", "https://site.test/z"
	h.LetGo(id, Answer{Draft: &d})
	ended(t, out)
	if b, _ := io.ReadAll(req.Body); req.URL.Path != "/z" || string(b) != "\x1f\x8b" || req.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("%+v %q", req, b)
	}

	// Nor one that is not UTF-8, which a draft would spoil.
	x, req = held(h, "caf\xe9", ctx)
	id, out = hold(t, h, x, req)
	d, _ = h.Draft(id)
	d.Headers = append(d.Headers, "x-c: 1")
	if err := h.LetGo(id, Answer{Draft: &d}); err != nil || d.BodyState != BodyFixed {
		t.Fatalf("%v %+v", err, d)
	}
	ended(t, out)
	if b, _ := io.ReadAll(req.Body); string(b) != "caf\xe9" || req.Header.Get("X-C") != "1" {
		t.Fatalf("%q", b)
	}

	// Long ones go as they are, whole.
	long := strings.Repeat("a", holdBody+1)
	x, req = held(h, long, ctx)
	id, out = hold(t, h, x, req)
	h.LetGo(id, Answer{})
	ended(t, out)
	if b, _ := io.ReadAll(req.Body); string(b) != long {
		t.Fatal("not whole")
	}
	if h.bodies != 0 || len(h.held) != 0 {
		t.Fatalf("%d bytes, %d held", h.bodies, len(h.held))
	}

	x, req = held(h, "", ctx)
	h.Clear()
	if _, waited, _ := x.Hold(req, "site.test"); waited {
		t.Fatal("waits unseen")
	}
	x, req = held(h, "", ctx)
	if _, waited, _ := x.Hold(req, "other.test"); waited {
		t.Fatal("another site waits")
	}
}

// On a phone the person leaves the viewer to use the app.
func TestHoldAway(t *testing.T) {
	h := holdingHub(t)
	h.Away = time.Minute
	h.asked.Store(now() - int64(30*time.Second))
	if !h.Watching() {
		t.Fatal("held requests are let go too soon")
	}
	h.asked.Store(now() - int64(2*time.Minute))
	if h.Watching() {
		t.Fatal("held for good")
	}
	h.asked.Store(now() - int64(30*time.Second))
	h.Hold(nil, "")
	if h.Watching() {
		t.Fatal("watched without a viewer, with nothing held")
	}
}

// A request never waits for good.
func TestHoldEnds(t *testing.T) {
	was := holdLook
	holdLook = 5 * time.Millisecond
	t.Cleanup(func() { holdLook = was })
	for name, end := range map[string]func(h *Hub){
		"nobody looks": func(h *Hub) { h.asked.Store(0) },
		"contents off": func(h *Hub) { h.SetContent(false) },
		"no sites":     func(h *Hub) { h.Hold(nil, "") },
		"other sites":  func(h *Hub) { h.Hold([]string{"else.test"}, "") },
		"clear":        func(h *Hub) { h.Clear() },
	} {
		h := holdingHub(t)
		x, req := held(h, "one", context.Background())
		_, out := hold(t, h, x, req)
		end(h)
		if o := ended(t, out); o != (outcome{waited: true}) {
			t.Fatalf("%s: %+v", name, o)
		}
		if b, _ := io.ReadAll(req.Body); string(b) != "one" {
			t.Fatalf("%s: %q", name, b)
		}
		on := name == "other sites" || name == "clear"
		if sites, _ := h.Holding(); (sites != nil) != on {
			t.Fatalf("%s: %v", name, sites)
		}
	}
	h := holdingHub(t)
	ctx, cancel := context.WithCancel(context.Background())
	x, req := held(h, "one", ctx)
	_, out := hold(t, h, x, req)
	cancel()
	if o := ended(t, out); !errors.Is(o.err, context.Canceled) {
		t.Fatalf("%+v", o)
	}
}

func TestSend(t *testing.T) {
	h := &Hub{}
	d := Draft{Method: "POST", URL: "https://site.test/a", Headers: []string{"X-A: 1"}, Body: "hi"}
	trip := func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		if req.Header.Get("X-A") != "1" || string(b) != "hi" || req.Host != "site.test" {
			return nil, errors.New("not as written")
		}
		return &http.Response{StatusCode: 201, ProtoMajor: 2, Header: http.Header{"Content-Type": {"text/plain"}}, ContentLength: -1, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}
	if _, err := h.Send(d, Options{}, trip); err == nil {
		t.Fatal("sent without contents")
	}
	h.SetContent(true)
	if err := func() error { h.After(0); return h.Hold([]string{"*"}, "") }(); err != nil { // one's own does not wait
		t.Fatal(err)
	}
	defer h.Stop()
	end := func(trip func(*http.Request) (*http.Response, error)) Event {
		t.Helper()
		id, err := h.Send(d, Options{App: "app", Rules: nil}, trip)
		if err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if ev, _ := h.Event(id); ev.Done {
				return ev
			}
		}
		t.Fatal("no end")
		return Event{}
	}
	if ev := end(trip); ev.Status != 201 || ev.RespBody != "ok" || ev.ReqBody != "hi" || !ev.Again || ev.App != "app" || ev.Proto != "h2" || ev.Error != "" {
		t.Fatalf("%+v", ev)
	}
	if ev := end(func(*http.Request) (*http.Response, error) { panic("x") }); ev.Error == "" {
		t.Fatalf("%+v", ev)
	}
	// One that fails before it is sent leaves nothing behind, and shows what
	// it was to say.
	d.Headers = []string{"Content-Type: text/plain"}
	before := runtime.NumGoroutine()
	for range 20 {
		if ev := end(func(*http.Request) (*http.Response, error) { return nil, errors.New("no way") }); ev.Error != "no way" || ev.ReqBody != "hi" {
			t.Fatalf("%+v", ev)
		}
	}
	for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before+2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
		}
	}
}

func TestDraftOfEvent(t *testing.T) {
	e := Event{ID: 5, Host: "site.test", Path: "/", Method: "POST", HasContent: true, Sent: 9, ReqHeaders: []string{"content-encoding: gzip", "content-length: 9", "x-a: 1"}}
	d, err := e.Draft()
	if err != nil || d.BodyState != BodyMissing || strings.Join(d.Headers, "") != "x-a: 1" {
		t.Fatalf("%v %+v", err, d)
	}
	e.ReqBody, e.ReqCut = "a", true
	if d, _ = e.Draft(); d.BodyState != BodyCut {
		t.Fatalf("%+v", d)
	}
	e.HasContent = false
	if _, err = e.Draft(); err == nil {
		t.Fatal("without contents")
	}
}

// With bodies in files a held request shows all of its own, an edited one what
// the person wrote, and a draft of an earlier one is made from the file.
func TestHoldWhole(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	t.Cleanup(h.Stop)
	h.KeepUpTo(-1)
	if err := h.Hold([]string{"site.test"}, ""); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{100, 20 << 10} { // in memory, in a file
		was, now := strings.Repeat("a", n), strings.Repeat("b", n+1)
		for _, edit := range []bool{false, true} {
			x, req := held(h, was, context.Background())
			id, out := hold(t, h, x, req)
			d, err := h.Draft(id)
			if err != nil || d.Body != was {
				t.Fatalf("%d of %d: %v", len(d.Body), n, err)
			}
			a := Answer{}
			if edit {
				d.Method, d.Body, was = "PUT", now, now
				a.Draft = &d
			}
			if err := h.LetGo(id, a); err != nil {
				t.Fatal(err)
			}
			ended(t, out)
			if b, _ := io.ReadAll(req.Body); string(b) != was {
				t.Fatalf("sent %d", len(b))
			}
			req.Body.Close()
			x.Finish(nil)
			h.Flush(5 * time.Second)
			d, err = h.Draft(id)
			if e, _ := h.Event(id); err != nil || d.Body != was || d.BodyState != "" || e.ReqBody != was || edit && e.ReqWhole != nil {
				t.Fatalf("edited %v: %d of %d, %q, %v", edit, len(d.Body), len(was), d.BodyState, err)
			}
			if b, ok := h.Body(id, true); !ok || b.Size != int64(len(was)) {
				t.Fatalf("edited %v: %+v", edit, b)
			}
		}
	}
	if n := files(); n != 1 {
		t.Errorf("%d files", n)
	}
	x, req := held(h, strings.Repeat("a", 40<<10), context.Background()) // longer than what is shown
	id, out := hold(t, h, x, req)
	h.LetGo(id, Answer{})
	ended(t, out)
	h.Flush(5 * time.Second)
	if d, err := h.Draft(id); err != nil || d.BodyState != BodyCut {
		t.Errorf("%q %v", d.BodyState, err)
	}
}

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://SITE.test./a":           "https://site.test/a",
		"https://b\u00dccher.test:8443/": "https://xn--bcher-kva.test:8443/",
		"https://b%C3%BCcher.test":       "https://xn--bcher-kva.test/",
		"https://secret\u3002test/":      "https://secret.test/",
		"https://my_site.test/A":         "https://my_site.test/A",
		"https://[2001:DB8::1]:44/":      "https://[2001:DB8::1]:44/",
		"https://xn--a.test/":            "https://xn--a.test/",
		"https://\u200d.test/":           "",
		"https://./":                     "",
	} {
		u, err := (&Draft{URL: in}).Address()
		if got := ""; err == nil {
			if got = u.String(); got != want {
				t.Errorf("%s: %s", in, got)
			}
		} else if want != "" {
			t.Errorf("%s: %v", in, err)
		}
	}
	six := Event{HasContent: true, Host: "2001:db8::1", Path: "/"}
	if d, err := six.Draft(); err != nil || d.URL != "https://[2001:db8::1]/" {
		t.Errorf("%+v %v", d, err)
	}
	e := Event{HasContent: true, WebSocket: true, Sent: 12, Host: "site.test", Path: "/"}
	if d, err := e.Draft(); err != nil || d.BodyState != "" {
		t.Errorf("%+v %v", d, err)
	}
}
