package inspect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
)

func answer(status int, body string, header ...string) *http.Response {
	h := http.Header{"Etag": {`"1"`}, "Cache-Control": {"max-age=9"}, "Set-Cookie": {"a=1", "b=2"}}
	for i := 0; i < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Status: "200 OK", Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}

type passed struct {
	resp    *http.Response
	blocked bool
}

// holdAnswer has an answer wait, and returns its number.
func holdAnswer(t *testing.T, h *Hub, x *Exchange, resp *http.Response) (uint64, chan passed) {
	t.Helper()
	out := make(chan passed, 1)
	go func() { out <- passed{resp, x.Response(resp, "site.test")} }()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if ev, _ := h.Event(x.ev.ID); ev.HeldAnswer == HeldWaiting {
			if ev.Done {
				t.Fatal("over while it waits")
			}
			return x.ev.ID, out
		}
	}
	t.Fatal("does not wait")
	return 0, nil
}

func got(t *testing.T, out chan passed) (*http.Response, string, bool) {
	t.Helper()
	select {
	case p := <-out:
		if p.blocked {
			return p.resp, "", true
		}
		b, err := io.ReadAll(p.resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		_ = p.resp.Body.Close()
		return p.resp, string(b), false
	case <-time.After(5 * time.Second):
		t.Fatal("still waits")
		return nil, "", false
	}
}

func asking(h *Hub, method string, ctx context.Context, rules ...content.Rule) *Exchange {
	x := Begin(Options{Hub: h, Host: "site.test", Rules: compile(rules)})
	req, _ := http.NewRequestWithContext(ctx, method, "https://site.test/a", nil)
	req.Header.Set("If-None-Match", `"1"`)
	x.Request(req, "site.test")
	if method == "GET" && req.Header.Get("If-None-Match") != "" {
		panic("the site may say that nothing is new")
	}
	return x
}

func holdingAnswers(t *testing.T) *Hub {
	t.Helper()
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	if err := h.Hold([]string{"site.test"}, HoldAnswers); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Stop)
	return h
}

func TestHoldAnswer(t *testing.T) {
	h := holdingAnswers(t)
	ctx := context.Background()
	x := asking(h, "GET", ctx)
	req, _ := http.NewRequest("GET", "https://site.test/a", nil)
	if _, waited, _ := x.Hold(req, "site.test"); waited {
		t.Fatal("the request waits too")
	}
	zip := string(encode(t, "gzip", `{"a":1}`))
	id, out := holdAnswer(t, h, x, answer(200, zip, "Content-Type", "application/json", "Content-Encoding", "gzip"))
	r, err := h.Reply(id)
	if err != nil || r.Status != 200 || r.Body != `{"a":1}` || r.BodyState != "" ||
		strings.Join(r.Headers, "|") != `cache-control: max-age=9|content-type: application/json|etag: "1"|set-cookie: a=1|set-cookie: b=2` {
		t.Fatalf("%v %+v", err, r)
	}
	if ev, _ := h.Event(id); ev.RespBody != `{"a":1}` || ev.Status != 200 {
		t.Fatalf("the viewer does not show it: %+v", ev)
	}
	if h.LetGo(id, Answer{}) == nil {
		t.Fatal("let go as a request")
	}
	for _, bad := range []Reply{{Status: 99}, {Status: 101}, {Status: 600}, {Status: 204, Body: "a"}, {Status: 200, Headers: []string{"Content-Length: 1"}},
		{Status: 200, Headers: []string{"content-encoding: br"}}, {Status: 200, Headers: []string{"X: a\nY: b"}}} {
		if h.LetReplyGo(id, ReplyAnswer{Reply: &bad}) == nil {
			t.Fatalf("taken: %+v", bad)
		}
	}
	r.Status, r.Body, r.Headers = 500, `{"a":22}`, append(r.Headers[1:], "X-New: yes")
	if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err != nil {
		t.Fatal(err)
	}
	resp, b, _ := got(t, out)
	if resp.StatusCode != 500 || resp.Status != "500 Internal Server Error" || b != `{"a":22}` || resp.ContentLength != 8 || resp.Header.Get("Content-Length") != "8" ||
		resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("X-New") != "yes" || resp.Header.Get("Etag") != "" || resp.Header.Get("Cache-Control") != "" || len(resp.Header["Set-Cookie"]) != 2 {
		t.Fatalf("%+v %s", resp, b)
	}
	if ev, _ := h.Event(id); ev.HeldAnswer != HeldChanged || ev.Status != 500 || ev.RespBody != b || !ev.Edited || !ev.Done || ev.Error != "" || ev.Recv != int64(len(zip)) {
		t.Fatalf("%+v", ev)
	}
	if h.LetReplyGo(id, ReplyAnswer{}) == nil {
		t.Fatal("answered twice")
	}

	// As it was, also as it was sent.
	id, out = holdAnswer(t, h, asking(h, "GET", ctx), answer(200, zip, "Content-Type", "application/json", "Content-Encoding", "gzip"))
	h.LetReplyGo(id, ReplyAnswer{})
	if resp, b, _ = got(t, out); b != zip || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Etag") == "" {
		t.Fatalf("%+v %q", resp, b)
	}
	if ev, _ := h.Event(id); ev.HeldAnswer != HeldSent || ev.Edited || !ev.Done {
		t.Fatalf("%+v", ev)
	}

	// Only the headers: the body stays compressed, and is not kept by the app
	// unless the person says so.
	id, out = holdAnswer(t, h, asking(h, "GET", ctx), answer(200, zip, "Content-Type", "application/json", "Content-Encoding", "gzip"))
	r, _ = h.Reply(id)
	r.Headers = append(r.Headers, "x-a: 1")
	h.LetReplyGo(id, ReplyAnswer{Reply: &r})
	if resp, b, _ = got(t, out); b != zip || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("X-A") != "1" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Etag") != "" {
		t.Fatalf("%+v %q", resp, b)
	}

	id, out = holdAnswer(t, h, asking(h, "GET", ctx), answer(200, "x", "Content-Type", "text/plain"))
	h.LetReplyGo(id, ReplyAnswer{Stop: true})
	if _, _, blocked := got(t, out); !blocked {
		t.Fatal("passed on")
	}
	if ev, _ := h.Event(id); ev.HeldAnswer != HeldStopped || ev.Blocked != "download" || !ev.Done {
		t.Fatalf("%+v", ev)
	}

	// What is no text goes as it is, or not at all.
	for _, none := range []bool{false, true} {
		id, out = holdAnswer(t, h, asking(h, "GET", ctx), answer(200, "\xff\x00", "Content-Type", "image/png"))
		r, _ = h.Reply(id)
		if r.BodyState != BodyFixed || r.Body != "" {
			t.Fatalf("%+v", r)
		}
		r.Body = "a"
		if h.LetReplyGo(id, ReplyAnswer{Reply: &r}) == nil {
			t.Fatal("taken")
		}
		r.Status, r.Body = 201, ""
		if none {
			r.Status = 204
		}
		h.LetReplyGo(id, ReplyAnswer{Reply: &r})
		if resp, b, _ = got(t, out); resp.StatusCode != r.Status || none != (b == "") || !none && b != "\xff\x00" {
			t.Fatalf("%+v %q", resp, b)
		}
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if ev, _ := h.Event(id); ev.Done {
				break
			} else if time.Now().After(end) {
				t.Fatal("not over")
			}
		}
	}

	// Without a body one can be written, but not for HEAD.
	id, out = holdAnswer(t, h, asking(h, "GET", ctx), &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody})
	h.LetReplyGo(id, ReplyAnswer{Reply: &Reply{Status: 200, Headers: []string{"content-type: text/plain"}, Body: "new"}})
	if resp, b, _ = got(t, out); resp.StatusCode != 200 || b != "new" {
		t.Fatalf("%+v %q", resp, b)
	}
	id, out = holdAnswer(t, h, asking(h, "HEAD", ctx), &http.Response{StatusCode: 200, Header: http.Header{"Content-Length": {"7"}}, ContentLength: 7, Body: http.NoBody})
	if h.LetReplyGo(id, ReplyAnswer{Reply: &Reply{Status: 200, Body: "a"}}) == nil {
		t.Fatal("taken")
	}
	h.LetReplyGo(id, ReplyAnswer{Reply: &Reply{Status: 404}})
	if resp, _, _ = got(t, out); resp.StatusCode != 404 || resp.Header.Get("Content-Length") != "7" {
		t.Fatalf("%+v", resp)
	}

	// A 304 says how long the body is that it does not have.
	id, out = holdAnswer(t, h, asking(h, "GET", ctx), &http.Response{StatusCode: 304, Header: http.Header{"Content-Length": {"7"}}, Body: http.NoBody})
	h.LetReplyGo(id, ReplyAnswer{Reply: &Reply{Status: 200}})
	if resp, _, _ = got(t, out); resp.StatusCode != 200 || resp.Header.Get("Content-Length") != "0" || resp.ContentLength != 0 {
		t.Fatalf("%+v", resp)
	}

	// An odd status can stay, and so does a header that is not UTF-8.
	id, out = holdAnswer(t, h, asking(h, "GET", ctx), answer(999, "a", "Content-Type", "text/plain", "X-Name", "caf\xe9\xe9"))
	r, _ = h.Reply(id)
	r.Headers = append(r.Headers, "x-name: added")
	j, _ := json.Marshal(r)
	r = Reply{}
	_ = json.Unmarshal(j, &r)
	r.Body = "b"
	if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err != nil {
		t.Fatal(err)
	}
	if resp, b, _ = got(t, out); resp.StatusCode != 999 || b != "b" || resp.Header.Get("X-Name") != "caf\xe9\xe9" {
		t.Fatalf("%+v %q", resp, b)
	}

	// Long ones go as they are, whole.
	long := strings.Repeat("a", holdBody+1)
	for _, n := range []int64{int64(len(long)), -1} {
		a := answer(200, long, "Content-Type", "text/plain")
		a.ContentLength = n
		id, out = holdAnswer(t, h, asking(h, "GET", ctx), a)
		h.LetReplyGo(id, ReplyAnswer{})
		if _, b, _ = got(t, out); b != long {
			t.Fatal("not whole")
		}
	}
	if h.bodies != 0 || len(h.held) != 0 {
		t.Fatalf("%d bytes, %d held", h.bodies, len(h.held))
	}
}

// The person sees what the rules made of an answer.
func TestHoldAnswerRules(t *testing.T) {
	h := holdingAnswers(t)
	x := asking(h, "GET", context.Background(), rule("download", "body", "one", "replace", "two", false))
	id, out := holdAnswer(t, h, x, answer(200, "one", "Content-Type", "text/plain"))
	if r, _ := h.Reply(id); r.Body != "two" {
		t.Fatalf("%+v", r)
	}
	h.LetReplyGo(id, ReplyAnswer{})
	if _, b, _ := got(t, out); b != "two" {
		t.Fatal(b)
	}
	// What a rule blocks does not wait.
	x = asking(h, "GET", context.Background(), rule("download", "body", "one", "block", "", false))
	if !x.Response(answer(200, "one", "Content-Type", "text/plain"), "site.test") {
		t.Fatal("not blocked")
	}
	if ev, _ := h.Event(x.ev.ID); !ev.Done || ev.HeldAnswer != "" || ev.Blocked != "download" {
		t.Fatalf("%+v", ev)
	}
}

// The person stops pausing a site while its answer still comes.
func TestHoldAnswerLate(t *testing.T) {
	h := holdingAnswers(t)
	pr, pw := io.Pipe()
	resp := answer(200, "", "Content-Type", "text/plain")
	resp.Body, resp.ContentLength = pr, -1
	x := asking(h, "GET", context.Background())
	out := make(chan passed, 1)
	go func() { out <- passed{resp, x.Response(resp, "site.test")} }()
	io.WriteString(pw, "one") // it is being read now
	h.Hold([]string{"other.test"}, HoldAnswers)
	pw.Close()
	if _, b, blocked := got(t, out); blocked || b != "one" {
		t.Fatalf("%v %q", blocked, b)
	}
}

func TestHoldAnswerEnds(t *testing.T) {
	was := holdLook
	holdLook = 5 * time.Millisecond
	t.Cleanup(func() { holdLook = was })
	for name, end := range map[string]func(h *Hub){
		"nobody looks":  func(h *Hub) { h.asked.Store(0) },
		"contents off":  func(h *Hub) { h.SetContent(false) },
		"no sites":      func(h *Hub) { h.Hold(nil, "") },
		"requests only": func(h *Hub) { h.Hold([]string{"site.test"}, HoldRequests) },
		"clear":         func(h *Hub) { h.Clear() },
	} {
		h := holdingAnswers(t)
		_, out := holdAnswer(t, h, asking(h, "GET", context.Background()), answer(200, "one", "Content-Type", "text/plain"))
		end(h)
		if _, b, blocked := got(t, out); blocked || b != "one" {
			t.Fatalf("%s: %v %q", name, blocked, b)
		}
	}
	h := holdingAnswers(t)
	ctx, cancel := context.WithCancel(context.Background())
	id, out := holdAnswer(t, h, asking(h, "GET", ctx), answer(200, "one", "Content-Type", "text/plain"))
	cancel()
	if _, _, blocked := got(t, out); !blocked {
		t.Fatal("passed on")
	}
	if ev, _ := h.Event(id); !ev.Done || ev.Error != context.Canceled.Error() || ev.HeldAnswer != "" {
		t.Fatalf("%+v", ev)
	}
}

// With bodies in files too, the viewer shows what the person wrote.
func TestHoldAnswerWhole(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	t.Cleanup(h.Stop)
	h.KeepUpTo(-1)
	if err := h.Hold([]string{"site.test"}, HoldBoth); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{100, 20 << 10} {
		id, out := holdAnswer(t, h, asking(h, "GET", context.Background()), answer(200, strings.Repeat("a", n), "Content-Type", "text/plain"))
		now := strings.Repeat("b", n+1)
		if err := h.LetReplyGo(id, ReplyAnswer{Reply: &Reply{Status: 200, Body: now}}); err != nil {
			t.Fatal(err)
		}
		got(t, out)
		h.Flush(5 * time.Second)
		if b, ok := h.Body(id, false); !ok || b.Size != int64(n+1) {
			t.Fatalf("%v %d", ok, b.Size)
		}
		if ev, _ := h.Event(id); ev.RespBody != now {
			t.Fatalf("%d", len(ev.RespBody))
		}
	}
}

// What the site sent is kept beside what the person made of it, with and
// without rules before.
func TestHoldAnswerBefore(t *testing.T) {
	h := holdingAnswers(t)
	for _, rules := range [][]content.Rule{nil, {rule("download", "body", "one", "replace", "two", false), rule("download", "headers", "x-a: 1", "replace", "x-a: 2", false)}} {
		x := asking(h, "GET", context.Background(), rules...)
		id, out := holdAnswer(t, h, x, answer(200, "one", "Content-Type", "text/plain", "X-A", "1"))
		r, _ := h.Reply(id)
		r.Status, r.Body = 404, "three"
		if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err != nil {
			t.Fatal(err)
		}
		got(t, out)
		ev, _ := h.Event(id)
		came, _ := ev.Answer(true)
		went, _ := ev.Answer(false)
		if !ev.Compares || came.Status != 200 || came.Body != "one" || came.Header("x-a") != "1" || went.Status != 404 || went.Body != "three" {
			t.Errorf("%d rules: %+v %+v", len(rules), came, went)
		}
	}
}

// All of the body taken out, by the person or a rule, is a change too, and so
// are the first headers.
func TestBeforeEmptied(t *testing.T) {
	h := holdingAnswers(t)
	for _, how := range []string{"person", "rule", "headers"} {
		var rules []content.Rule
		if how == "rule" {
			rules = append(rules, rule("download", "body", "one", "replace", "", false))
		}
		x := asking(h, "GET", context.Background(), rules...)
		resp := answer(200, "one", "Content-Type", "text/plain")
		if how == "headers" {
			resp.Header = http.Header{}
		}
		id, out := holdAnswer(t, h, x, resp)
		r, _ := h.Reply(id)
		switch how {
		case "person":
			r.Body = ""
		case "headers":
			r.Headers = []string{"x-new: 1"}
		}
		if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err != nil {
			t.Fatal(err)
		}
		got(t, out)
		ev, _ := h.Event(id)
		came, _ := ev.Answer(true)
		went, _ := ev.Answer(false)
		if how == "headers" {
			if came.Header("x-new") != "" || went.Header("x-new") != "1" {
				t.Errorf("%+v %+v", came, went)
			}
		} else if came.Body != "one" || went.Body != "" || went.State != "" {
			t.Errorf("%s: %+v %+v", how, came, went)
		}
	}
}
