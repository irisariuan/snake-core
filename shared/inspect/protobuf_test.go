package inspect

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/protobuf"
	"github.com/irisariuan/snake-core/shared/websock"
)

// Protobuf is kept apart from texts, passes unchanged, and no rule is for it.
func TestProtobufKept(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	const msg = "\x0a\x05snake"
	for _, most := range []int64{0, -1} {
		h.KeepUpTo(most)
		e := fetch(h, nil, "application/x-protobuf", msg, 100)
		if string(e.RespData) != msg || e.RespBody != "" || e.RespCut || (e.RespWhole != nil) != (most != 0) {
			t.Fatalf("%d: %+v", most, e)
		}
		if b, ok := h.Body(e.ID, false); !ok || b.Size != int64(len(msg)) {
			t.Fatalf("%d: %+v", most, b)
		}
		long := strings.Repeat(msg, 20<<10)
		if e = fetch(h, nil, "application/grpc", long, int64(len(long))+1); !e.RespCut || len(e.RespData) == 0 || !strings.HasPrefix(long, string(e.RespData)) {
			t.Fatalf("%d: cut %v, %d bytes", most, e.RespCut, len(e.RespData))
		}
		if e = fetch(h, nil, "application/octet-stream", msg, 100); e.RespData != nil {
			t.Fatal("of another kind")
		}
	}
	if l := h.After(0); l.Events[0].RespData != nil {
		t.Fatal("the list has contents")
	}

	h.KeepUpTo(0)
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write([]byte(msg))
	_ = w.Close()
	was := zipped.String()
	stop := compile([]content.Rule{{Direction: "upload", Where: "body", Pattern: "snake", Action: "block"}})
	x := Begin(Options{Hub: h, Host: "a.example", Rules: stop})
	req, _ := http.NewRequest("POST", "https://a.example/x", strings.NewReader(was))
	req.Header.Set("Content-Type", "application/protobuf")
	req.Header.Set("Content-Encoding", "gzip")
	if x.Request(req, "a.example") {
		t.Fatal("blocked")
	}
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != was || req.ContentLength != int64(len(was)) {
		t.Fatalf("%q %v", got, err)
	}
	x.Finish(nil)
	e, _ := h.Event(x.ev.ID)
	if string(e.ReqData) != msg || e.ReqBody != "" {
		t.Fatalf("%+v", e)
	}
	if d, err := e.Draft(); err != nil || d.BodyState != "" || d.BodyFormat != BodyProtobuf || d.Body != "1: \"snake\"\n" {
		t.Fatalf("%+v %v", d, err)
	}
	e.ReqCut = true
	if d, err := e.Draft(); err != nil || d.BodyState != BodyMissing {
		t.Fatalf("cut: %+v %v", d, err)
	}
	h.SetContent(false)
	if e, _ = h.Event(x.ev.ID); e.ReqData != nil || h.size != 0 {
		t.Fatalf("still there: %d", h.size)
	}
}

func zip(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.String()
}

// A person edits Protobuf as a text; what they leave goes as it came.
func TestProtobufEdited(t *testing.T) {
	const msg = "\x0a\x05snake\x10\x07"
	for _, zipped := range []bool{false, true} {
		h := holdingHub(t)
		sent := msg
		start := func() (*Exchange, *http.Request, uint64, chan outcome) {
			x := Begin(Options{Hub: h, Host: "site.test"})
			req, _ := http.NewRequest("POST", "https://site.test/x", strings.NewReader(sent))
			req.Header.Set("Content-Type", "application/x-protobuf")
			if zipped {
				req.Header.Set("Content-Encoding", "gzip")
			}
			if x.Request(req, "site.test") {
				t.Fatal("blocked")
			}
			id, out := hold(t, h, x, req)
			return x, req, id, out
		}
		if zipped {
			sent = zip(msg)
		}
		_, req, id, out := start()
		d, err := h.Draft(id)
		if err != nil || d.Body != "1: \"snake\"\n2: 7\n" || d.BodyState != "" || d.BodyFormat != BodyProtobuf || len(d.Headers) != 1 {
			t.Fatalf("%+v %v", d, err)
		}
		// Only a header.
		d.Headers = append(d.Headers, "x-a: 1")
		if err := h.LetGo(id, Answer{Draft: &d}); err != nil {
			t.Fatal(err)
		}
		ended(t, out)
		if b, _ := io.ReadAll(req.Body); string(b) != sent || (req.Header.Get("Content-Encoding") != "") != zipped || req.Header.Get("X-A") != "1" || req.ContentLength != int64(len(sent)) {
			t.Fatalf("%q %v", b, req.Header)
		}

		x, req, id, out := start()
		d, _ = h.Draft(id)
		d.Body, d.BodyFormat = "1: \"bird\"\n2: x", "" // an app may leave out what it does not know
		if err := h.LetGo(id, Answer{Draft: &d}); err == nil || !strings.HasPrefix(err.Error(), "line 2 ") {
			t.Fatal(err)
		}
		d.Body = "1: \"bird\"\n2: 8"
		if err := h.LetGo(id, Answer{Draft: &d}); err != nil {
			t.Fatal(err)
		}
		ended(t, out)
		const want = "\x0a\x04bird\x10\x08"
		if b, _ := io.ReadAll(req.Body); string(b) != want || req.Header.Get("Content-Encoding") != "" || req.ContentLength != int64(len(want)) {
			t.Fatalf("%q %v", b, req.Header)
		}
		x.Finish(nil)
		e, _ := h.Event(id)
		if string(e.ReqData) != want || e.ReqBody != "" || e.Sent != int64(len(want)) {
			t.Fatalf("%+v", e)
		}
		if came, went := e.Request(true), e.Request(false); came.Body != "1: \"snake\"\n2: 7\n" || went.Body != "1: \"bird\"\n2: 8\n" {
			t.Fatalf("%+v %+v", came, went)
		}
		h.mu.Lock()
		if h.bodies != 0 {
			t.Fatalf("%d bytes of room are gone", h.bodies)
		}
		h.mu.Unlock()

		// Sent again.
		if d, err = h.Draft(id); err != nil || d.Body != "1: \"bird\"\n2: 8\n" {
			t.Fatalf("%+v %v", d, err)
		}
		d.Body, d.BodyFormat = "1: \"fish\"", ""
		d.Headers = []string{"content-type: application/octet-stream"} // it stands for the same all the same
		got := make(chan string, 1)
		again, err := h.Send(d, Options{}, func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			got <- string(b)
			return &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
		})
		if err != nil || <-got != "\x0a\x04fish" {
			t.Fatal(err)
		}
		if e, _ = h.Event(again); string(e.ReqData) != "\x0a\x04fish" {
			t.Fatalf("%+v", e)
		}
		if d.Body = "1: "; true {
			if _, err := h.Send(d, Options{}, nil); err == nil {
				t.Fatal("sent")
			}
		}
	}
}

func TestProtobufReply(t *testing.T) {
	h := holdingHub(t)
	if err := h.Hold([]string{"site.test"}, HoldAnswers); err != nil {
		t.Fatal(err)
	}
	for _, change := range []bool{false, true} {
		x, _ := held(h, "one", t.Context())
		sent := zip("\x08\x05")
		resp := answer(200, sent, "Content-Type", "application/protobuf", "Content-Encoding", "gzip")
		id, out := holdAnswer(t, h, x, resp)
		r, err := h.Reply(id)
		if err != nil || r.Body != "1: 5\n" || r.BodyFormat != BodyProtobuf || r.BodyState != "" {
			t.Fatalf("%+v %v", r, err)
		}
		want := sent
		if r.Headers = append(r.Headers, "x-a: 1"); change {
			r.Body, want = "1: y", "\x08\x06"
			if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err == nil {
				t.Fatal("passed on")
			}
			r.Body = "1: 6"
		}
		if err := h.LetReplyGo(id, ReplyAnswer{Reply: &r}); err != nil {
			t.Fatal(err)
		}
		if resp, b, blocked := got(t, out); blocked || b != want || (resp.Header.Get("Content-Encoding") == "") != change || resp.ContentLength != int64(len(want)) {
			t.Fatalf("%q %v", b, resp.Header)
		}
		if e, _ := h.Event(id); change && string(e.RespData) != want {
			t.Fatalf("%+v", e)
		} else if s, _ := e.Answer(false); change && s.Body != "1: 6\n" {
			t.Fatalf("%+v", s)
		}
		h.mu.Lock()
		if h.bodies != 0 {
			t.Fatalf("%d bytes of room are gone", h.bodies)
		}
		h.mu.Unlock()
	}
}

// A draft that was opened while it waited is still Protobuf afterwards, and no
// rule or fake answer gets the text that stands for a body.
func TestProtobufLater(t *testing.T) {
	h := holdingHub(t)
	x := Begin(Options{Hub: h, Host: "site.test"})
	req, _ := http.NewRequest("POST", "https://site.test/x", strings.NewReader("\x08\x05"))
	req.Header.Set("Content-Type", "application/x-protobuf")
	x.Request(req, "site.test")
	id, out := hold(t, h, x, req)
	d, _ := h.Draft(id)
	changed := d
	changed.Body = "1: 6"
	if err := h.LetGo(id, Answer{Draft: &changed}); err != nil {
		t.Fatal(err)
	}
	ended(t, out)
	x.Finish(nil)
	got := make(chan string, 1)
	if _, err := h.Send(d, Options{}, func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		return &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
	}); err != nil || <-got != "\x08\x05" {
		t.Fatal(err)
	}
	if _, came, _, _, err := h.Came(id, 1000); err != nil || came.Body != "\x08\x05" || came.State != "" || !came.Data {
		t.Fatalf("%+v %v", came, err)
	}
	if d.From = 999; true {
		if _, err := h.Send(d, Options{}, nil); err == nil {
			t.Fatal("the text was sent")
		}
	}
}

// Small bodies that come at once can all be edited.
func TestProtobufTogether(t *testing.T) {
	h := holdingHub(t)
	if err := h.Hold([]string{"site.test"}, HoldAnswers); err != nil {
		t.Fatal(err)
	}
	const n = 20
	var ids []uint64
	out := make(chan passed, n)
	for range n {
		x, _ := held(h, "one", t.Context())
		ids = append(ids, x.ev.ID)
		go func() {
			resp := answer(200, "\x0a\xb8\x17"+strings.Repeat("a", 3000), "Content-Type", "application/protobuf")
			out <- passed{resp, x.Response(resp, "site.test")}
		}()
	}
	for _, id := range ids {
		var r Reply
		err := errReplyNotHeld
		for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); time.Sleep(time.Millisecond) {
			r, err = h.Reply(id)
		}
		if err != nil || r.BodyFormat != BodyProtobuf {
			t.Errorf("%q %v", r.BodyState, err)
		}
		_ = h.LetReplyGo(id, ReplyAnswer{})
	}
	for range n {
		got(t, out)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.bodies != 0 {
		t.Errorf("%d bytes of room are gone", h.bodies)
	}
}

// Rules with a field change it, and what it was is kept as a text.
func TestProtobufRules(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	f, _ := content.ParseField("1")
	rule := func(dir, where string) []*content.Rule {
		return compile([]content.Rule{{Direction: dir, Where: where, Action: content.Replace, Replace: `"bird"`, Field: &f}})
	}
	x := Begin(Options{Hub: h, Host: "a.example", Rules: rule(content.Upload, content.Body)})
	req, _ := http.NewRequest("POST", "https://a.example/x", strings.NewReader("\x00\x00\x00\x00\x07\x0a\x05snake"))
	req.Header.Set("Content-Type", "application/grpc")
	if x.Request(req, "a.example") {
		t.Fatal("blocked")
	}
	const now = "\x00\x00\x00\x00\x06\x0a\x04bird"
	if b, err := io.ReadAll(req.Body); err != nil || string(b) != now {
		t.Fatalf("%q %v", b, err)
	}
	x.Finish(nil)
	e, _ := h.Event(x.ev.ID)
	if e.ReqBody != "" || string(e.ReqData) != now || e.Before == nil || e.Before.ReqBody == nil || *e.Before.ReqBody != (BeforeBody{Text: "1: \"snake\"\n", Protobuf: true}) {
		t.Fatalf("%+v %+v", e, e.Before)
	}
	_, came, _, _, err := h.Came(e.ID, 1<<20)
	if err != nil || !came.Data || came.State != "" || came.Body != "\x00\x00\x00\x00\x07\x0a\x05snake" || came.Shown().Body != "1: \"snake\"\n" {
		t.Fatalf("%+v %v", came, err)
	}

	x = Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: rule(content.Download, content.InMessage)})
	req, _ = http.NewRequest("GET", "https://a.test/ws", nil)
	req.Header = http.Header{"Upgrade": {"websocket"}}
	x.Request(req, "a.test")
	r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: strings.NewReader("\x82\x07\x0a\x05snake\x82\x26\x0a\x24" + strings.Repeat("k", 36) + "\x82\x03\xff\xff\xff")}}
	x.Response(r, "a.test")
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "\x82\x06\x0a\x04bird\x82\x06\x0a\x04bird\x82\x03\xff\xff\xff" {
		t.Fatalf("%q %v", b, err)
	}
	x.Finish(nil)
}

// More of it than its start is in the store.
func TestProtobufCame(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	h.KeepUpTo(-1)
	body := "\x08\x05" + strings.Repeat("\x12\x05snake", 20000)
	e := fetch(h, nil, "application/x-protobuf", body, int64(len(body))+1)
	if _, _, a, _, err := h.Came(e.ID, 1<<20); err != nil || a.Body != body || a.State != "" || !a.Data {
		t.Errorf("%d bytes %q %v", len(a.Body), a.State, err)
	}
	if _, _, a, _, err := h.Came(e.ID, 100<<10); err != nil || !strings.HasPrefix(body, a.Body) || a.State != BodyCut || !a.Data {
		t.Errorf("%d bytes %q %v", len(a.Body), a.State, err)
	}
}

// Extensions get a text for it, and what they make of that goes on as bytes.
func TestProtobufOfExtensions(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	host.Set([]extension.Source{{Name: "a", Allowed: true, Code: `
		function change(s) { return s === null ? s : s.replace("snake", "bird").replace("wrong", "\"\nwrong"); }
		function request(r) { if (r.protobuf) r.protobuf = change(r.protobuf); }
		function answer(a) { if (a.protobuf) a.protobuf = change(a.protobuf); }
		function websocket(m) { if (m.protobuf) m.protobuf = change(m.protobuf); }`}})
	rule := func(dir, where string) content.Rule {
		return content.Rule{Direction: dir, Where: where, Action: content.Extension, Run: &content.Run{Name: "a"}}
	}
	rules := compile([]content.Rule{rule("upload", content.Whole), rule("download", content.Whole), rule("download", content.InMessage)})
	const snake, bird = "\x0a\x05snake", "\x0a\x04bird"
	const frames, changed = "\x00\x00\x00\x00\x07" + snake, "\x00\x00\x00\x00\x06" + bird
	for _, c := range []struct {
		kind, body, want string
		problem          bool
	}{
		{"application/x-protobuf", snake, bird, false},
		{"application/x-protobuf", "\x0a\x05wrong", "\x0a\x05wrong", true},
		{"application/x-protobuf", "snake", "snake", false}, // it is none
		{"application/grpc", frames, changed, false},
		{"application/grpc", frames + frames, changed + frames, false},
	} {
		x := Begin(Options{Hub: h, Host: "a.test", Rules: rules, Extensions: host})
		req, _ := http.NewRequest("POST", "https://a.test/x", strings.NewReader(c.body))
		req.Header.Set("Content-Type", c.kind)
		if x.Request(req, "a.test") {
			t.Fatal("blocked")
		}
		if b, err := io.ReadAll(req.Body); err != nil || string(b) != c.want || req.ContentLength != int64(len(c.want)) {
			t.Errorf("%q: %q %v", c.body, b, err)
		}
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {c.kind}}, Body: io.NopCloser(strings.NewReader(c.body)), ContentLength: int64(len(c.body)), Trailer: http.Header{"Grpc-Status": {"0"}}}
		if x.Response(resp, "a.test") {
			t.Fatal("blocked")
		}
		if b, err := io.ReadAll(resp.Body); err != nil || string(b) != c.want || strings.HasSuffix(c.kind, "grpc") && (resp.Trailer == nil || resp.ContentLength >= 0) {
			t.Errorf("%q: %q %v %+v", c.body, b, err, resp)
		}
		_ = resp.Body.Close()
		x.Finish(nil)
		e, _ := h.Event(x.ev.ID)
		if c.want != c.body && (e.Before == nil || e.Before.ReqBody == nil || !e.Before.ReqBody.Protobuf || !e.Before.RespBody.Protobuf || !strings.Contains(e.Before.ReqBody.Text, "snake")) {
			t.Errorf("%q: %+v", c.body, e.Before)
		}
		if problem := len(e.Matches) == 2 && strings.Contains(e.Matches[0].Problem, "of the Protobuf body cannot be read"); problem != c.problem {
			t.Errorf("%q: %+v", c.body, e.Matches)
		}
		if m, _, err := e.Message(false); c.body == snake && (err != nil || m.Body == nil || *m.Body != "1: \"bird\"\n" || m.Format != protobuf.Message) {
			t.Errorf("%+v %v", m, err)
		}
	}
	// An answer that goes on is not waited for long.
	x := Begin(Options{Hub: h, Host: "a.test", Rules: rules, Extensions: host})
	req, _ := http.NewRequest("GET", "https://a.test/x", nil)
	x.Request(req, "a.test")
	body, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = io.WriteString(w, frames) }()
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/grpc"}}, Body: body, ContentLength: -1}
	start := time.Now()
	x.Response(resp, "a.test")
	b := make([]byte, len(frames))
	if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != frames || time.Since(start) > 3*time.Second {
		t.Errorf("%q %v after %v", b, err, time.Since(start))
	}

	x = Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: rules, Extensions: host})
	req, _ = http.NewRequest("GET", "https://a.test/ws", nil)
	req.Header = http.Header{"Upgrade": {"websocket"}}
	x.Request(req, "a.test")
	r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: strings.NewReader("\x82\x07" + snake + "\x82\x26\x0a\x24snake" + strings.Repeat("k", 31) + "\x82\x07\x0a\x05wrong\x82\x05snake\x82\x03\xff\xff\xff\x81\x05snake")}}
	x.Response(r, "a.test")
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "\x82\x06"+bird+"\x82\x25\x0a\x23bird"+strings.Repeat("k", 31)+"\x82\x07\x0a\x05wrong\x82\x05snake\x82\x03\xff\xff\xff\x81\x05snake" {
		t.Errorf("%q %v", b, err)
	}
	if most, room := host.Bodies(); room.Take(t.Context(), extension.Phone.Bodies-most) != nil {
		t.Error("the room is not given back")
	}
}

// What a script does not know of does it no harm, and extensions that come one
// after the other have the same body.
func TestProtobufOfOldExtensions(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	host.Set([]extension.Source{
		{Name: "old", Allowed: true, Code: `
			function answer(a) { if (a.body !== null) a.body = JSON.stringify(JSON.parse(a.body)); }
			function websocket(m) { if (m.text !== null) JSON.parse(m.text); }`},
		{Name: "type", Allowed: true, Code: `function answer(a) { a.headers["content-type"] = "application/octet-stream"; }`},
		{Name: "new", Allowed: true, Code: `function answer(a) { a.protobuf = a.protobuf.replace("snake", "bird"); }`},
	})
	var rules []content.Rule
	for _, name := range []string{"old", "type", "new"} {
		rules = append(rules, content.Rule{Direction: "download", Where: content.Whole, Action: content.Extension, Run: &content.Run{Name: name, Block: true}})
	}
	rules = append(rules, content.Rule{Direction: "download", Where: content.InMessage, Action: content.Extension, Run: &content.Run{Name: "old", Block: true}})
	x := Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: compile(rules), Extensions: host})
	req, _ := http.NewRequest("GET", "https://a.test/x", nil)
	x.Request(req, "a.test")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-protobuf"}}, Body: io.NopCloser(strings.NewReader("\x0a\x05snake")), ContentLength: 7}
	if x.Response(resp, "a.test") {
		t.Fatalf("blocked: %+v", x.ev.Matches)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "\x0a\x04bird" {
		t.Errorf("%q %v", b, err)
	}
	x = Begin(Options{Hub: h, Host: "a.test", Proto: "http/1.1", Rules: compile(rules), Extensions: host})
	req.Header = http.Header{"Upgrade": {"websocket"}}
	x.Request(req, "a.test")
	r := &http.Response{StatusCode: 101, Header: http.Header{"Upgrade": {"websocket"}}, Body: &fakeSite{Reader: strings.NewReader("\x82\x02\x08\x05")}}
	x.Response(r, "a.test")
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "\x82\x02\x08\x05" {
		t.Errorf("%q %v", b, err)
	}
}

// Large ones that come at once wait for each other, but not all for all.
func TestProtobufRoomOfExtensions(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	host.Set([]extension.Source{{Name: "a", Allowed: true, Code: `function answer(a) { if (a.protobuf) a.headers["x-seen"] = "1"; }`}})
	rules := compile([]content.Rule{{Direction: "download", Where: content.Whole, Action: content.Extension, Run: &content.Run{Name: "a"}}})
	body := "\x0a\x80\xc0\x0f" + strings.Repeat("a", 0x0f<<14|0x40<<7)
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			x := Begin(Options{Hub: h, Host: "a.test", Rules: rules, Extensions: host})
			req, _ := http.NewRequest("GET", "https://a.test/x", nil)
			x.Request(req, "a.test")
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-protobuf"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
			x.Response(resp, "a.test")
			if b, err := io.ReadAll(resp.Body); err != nil || string(b) != body || resp.Header.Get("X-Seen") == "" {
				t.Errorf("%d bytes %v %v %+v", len(b), err, resp.Header, x.ev.Matches)
			}
			x.Finish(nil)
		})
	}
	all.Wait()
}

// A reply is Protobuf by itself, whatever the request was, and a long message
// that is a text too does not fail.
func TestProtobufRepliesOfExtensions(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	host := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer host.Close()
	host.Set([]extension.Source{{Name: "a", Allowed: true, Code: `function request(r) { return reply({ protobuf: "1: 5" }); }
		function websocket(m) { m.text = m.text.replace("<", "a"); }`}})
	run := &content.Run{Name: "a", Block: true}
	x := Begin(Options{Hub: h, Host: "a.test", Rules: compile([]content.Rule{{Direction: "upload", Where: content.Whole, Action: content.Extension, Run: run}}), Extensions: host})
	req, _ := http.NewRequest("POST", "https://a.test/x", strings.NewReader("\x00\x00\x00\x00\x07\x0a\x05snake"))
	req.Header.Set("Content-Type", "application/grpc")
	x.Request(req, "a.test")
	if x.reply == nil || string(x.reply.Body) != "\x08\x05" || x.reply.Header.Get("Content-Type") != "application/x-protobuf" {
		t.Errorf("%+v", x.reply)
	}
	s := &side{x: Begin(Options{Hub: h, Host: "a.test", Rules: compile([]content.Rule{{Direction: "download", Where: content.InMessage, Action: content.Extension, Run: run}}), Extensions: host}), host: "a.test", dir: "download"}
	s.Mode(websock.Binary)
	long := []byte("\x0a\x24" + strings.Repeat("<", 36))
	long = bytes.Repeat(long, 1600)
	if out, drop := s.Edit(websock.Binary, long, false); drop || !bytes.HasPrefix(out, []byte("\x0a\x24a<")) || len(out) != len(long) {
		t.Errorf("%v %.9q %+v", drop, out, s.x.ev.Matches)
	}
}
