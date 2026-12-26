package inspect

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/irisariuan/snake-core/shared/content"
)

func rule(dir, where, pat, action, repl string, regex bool) content.Rule {
	return content.Rule{Direction: dir, Where: where, Pattern: pat, Regex: regex, Action: action, Replace: repl}
}

func encode(t *testing.T, enc, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch enc {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "deflate":
		w = zlib.NewWriter(&b)
	default:
		return []byte(text)
	}
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	return b.Bytes()
}

// oneByte returns its data one byte per Read.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }
func (o oneByte) Close() error               { return nil }

func compile(rules []content.Rule) (out []*content.Rule) {
	for i, r := range rules {
		r.Index = i + 1
		c, err := r.Compile()
		if err != nil {
			panic(err)
		}
		out = append(out, c)
	}
	return out
}

func exchange(rules []content.Rule, hub *Hub) *Exchange {
	if hub == nil {
		hub = &Hub{}
	}
	return Begin(Options{Hub: hub, Rules: compile(rules), Policy: "Work", App: "browser", Host: "www.example.com", Proto: "h2"})
}

func TestResponseBodies(t *testing.T) {
	text := strings.Repeat("<p>Hello World, hello moon.</p>\n", 500)
	for _, enc := range []string{"", "gzip", "deflate"} {
		raw := encode(t, enc, text)
		// record: the original bytes pass, compressed as they came.
		hub := &Hub{}
		x := exchange([]content.Rule{rule("download", "body", "hello", "record", "", false)}, hub)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: oneByte{bytes.NewReader(raw)}}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		if x.Response(resp, "www.example.com") {
			t.Fatalf("%q: blocked", enc)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, raw) || resp.Header.Get("Content-Encoding") != enc {
			t.Fatalf("%q record: err %v, bytes kept %v", enc, err, bytes.Equal(got, raw))
		}
		if len(x.ev.Matches) != 1 || x.ev.Matches[0].Count != 1000 || !x.ev.Done || x.ev.Recv != int64(len(raw)) {
			t.Fatalf("%q record: event %+v", enc, x.ev)
		}
		if hub.Counters().Recorded != 1000 {
			t.Errorf("%q: counters %+v", enc, hub.Counters())
		}
		// replace: decompressed and rewritten.
		x = exchange([]content.Rule{rule("download", "body", `(?i)hello (\w+)`, "replace", "Bye $1", true)}, nil)
		resp = &http.Response{StatusCode: 200, ContentLength: int64(len(raw)), Header: http.Header{"Content-Type": {"text/html"}, "Content-Length": {"1"}},
			Body: io.NopCloser(bytes.NewReader(raw))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		x.Response(resp, "www.example.com")
		got, err = io.ReadAll(resp.Body)
		want := strings.NewReplacer("Hello World", "Bye World", "hello moon", "Bye moon").Replace(text)
		if err != nil || string(got) != want {
			t.Fatalf("%q replace: err %v, ok %v", enc, err, string(got) == want)
		}
		if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 || !x.ev.Edited {
			t.Errorf("%q replace: headers %v, length %d", enc, resp.Header, resp.ContentLength)
		}
		// block: the reader fails at the match.
		x = exchange([]content.Rule{rule("download", "body", "moon", "block", "", false)}, nil)
		resp = &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(bytes.NewReader(raw))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		x.Response(resp, "www.example.com")
		if _, err = io.ReadAll(resp.Body); err != content.ErrBlocked || x.ev.Blocked != "download" {
			t.Fatalf("%q block: err %v, event %+v", enc, err, x.ev)
		}
		_ = resp.Body.Close()
	}
}

func TestUntouchedBodies(t *testing.T) {
	rules := []content.Rule{rule("download", "body", "a", "replace", "b", false)}
	for name, h := range map[string]http.Header{
		"an image":            {"Content-Type": {"image/png"}},
		"no type":             {},
		"an unknown encoding": {"Content-Type": {"text/html"}, "Content-Encoding": {"compress"}},
		"two encodings":       {"Content-Type": {"text/html"}, "Content-Encoding": {"gzip, br"}},
	} {
		x := exchange(rules, nil)
		resp := &http.Response{StatusCode: 200, Header: h.Clone(), Body: io.NopCloser(strings.NewReader("aaa"))}
		x.Response(resp, "www.example.com")
		got, _ := io.ReadAll(resp.Body)
		if string(got) != "aaa" || len(x.ev.Matches) != 0 {
			t.Errorf("%s: body %q, matches %v", name, got, x.ev.Matches)
		}
	}
}

func TestRequestRules(t *testing.T) {
	rules := []content.Rule{
		rule("upload", "url", `utm_[a-z]+=[^&]*&?`, "replace", "", true),
		rule("upload", "headers", `^user-agent: .*$`, "replace", "user-agent: plain", true),
		rule("upload", "headers", "x-secret", "block", "", false),
		rule("upload", "body", "password=", "record", "", false),
	}
	hub := &Hub{}
	hub.SetContent(true)
	x := exchange(rules, hub)
	req, _ := http.NewRequest("POST", "https://www.example.com/login?utm_source=a&id=5&utm_medium=b", strings.NewReader("user=a&password=b"))
	req.Header.Set("User-Agent", "Browser/1.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br;q=0.9, zstd")
	if x.Request(req, "www.example.com") {
		t.Fatal("blocked")
	}
	if got := req.URL.RequestURI(); got != "/login?id=5&" {
		t.Errorf("address %q", got)
	}
	if got := req.Header.Get("User-Agent"); got != "plain" {
		t.Errorf("user agent %q", got)
	}
	if got := req.Header.Get("Accept-Encoding"); got != "gzip, deflate" {
		t.Errorf("encodings %q", got)
	}
	body, _ := io.ReadAll(req.Body)
	req.Body.Close()
	if string(body) != "user=a&password=b" || x.ev.ReqBody != string(body) || len(x.ev.ReqHeaders) == 0 {
		t.Errorf("body %q, kept %+v", body, x.ev)
	}
	x = exchange(rules, nil)
	req, _ = http.NewRequest("GET", "https://www.example.com/", nil)
	req.Header.Set("X-Secret", "1")
	if !x.Request(req, "www.example.com") || x.ev.Blocked != "upload" {
		t.Error("not blocked by the header rule")
	}
}

// What is changed is asked for whole, and not kept by the app.
func TestEditedAnswerIsNotCached(t *testing.T) {
	x := exchange([]content.Rule{rule("download", "body", "a", "replace", "b", false)}, nil)
	req, _ := http.NewRequest("GET", "https://www.example.com/"+strings.Repeat("x", 9000), nil)
	req.Header.Set("If-None-Match", `"1"`)
	x.Request(req, "www.example.com")
	if req.Header.Get("If-None-Match") != "" || len(x.ev.Path) > pathMax+4 || len(req.URL.Path) != 9001 {
		t.Errorf("%v, %d", req.Header, len(x.ev.Path))
	}
	res := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}, "Etag": {`"1"`}, "Cache-Control": {"max-age=9"}}, Body: io.NopCloser(strings.NewReader("a"))}
	x.Response(res, "www.example.com")
	if res.Header.Get("ETag") != "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%v", res.Header)
	}
}

func TestHub(t *testing.T) {
	h := &Hub{}
	send := func(path string) *Exchange {
		x := Begin(Options{Hub: h, Host: "a.example", Proto: "h2"})
		req, _ := http.NewRequest("GET", "https://a.example"+path, nil)
		req.Header.Set("Cookie", "secret")
		x.Request(req, "a.example")
		return x
	}
	send("/before")
	if h.Watching() || len(h.ring) != 0 {
		t.Fatal("kept with no viewer")
	}
	if l := h.After(0); len(l.Events) != 0 || !h.Watching() {
		t.Fatalf("%+v", l)
	}
	h.SetContent(true)
	x := send("/x")
	send("/y")
	l := h.After(0)
	if len(l.Events) != 2 || l.Events[0].Path != "/x" || l.Events[0].Done || !l.Events[0].HasContent || l.Events[0].ReqHeaders != nil || !l.Content {
		t.Fatalf("%+v", l)
	}
	h.asked.Store(0) // the viewer left, and comes back
	x.Finish(nil)
	if n := h.After(l.Seq); len(n.Events) != 1 || !n.Events[0].Done || n.Events[0].ID != l.Events[0].ID {
		t.Errorf("what changed: %+v", n)
	}
	if n := h.After(1 << 40); len(n.Events) != 2 {
		t.Errorf("after a restart: %+v", n)
	}
	if e, ok := h.Event(l.Events[0].ID); !ok || len(e.ReqHeaders) != 1 || h.size == 0 {
		t.Errorf("%+v", e)
	}
	x = send("/z")
	h.SetContent(false)
	x.Finish(nil) // it began while content was kept
	for _, e := range h.ring {
		if e.ReqHeaders != nil || e.HasContent {
			t.Errorf("after content off: %+v", e)
		}
	}
	if h.size != 0 {
		t.Errorf("size %d", h.size)
	}
	// Bounded, by number and by size.
	h.SetContent(true)
	for i := range hubKeep + 50 {
		h.publish(Event{ID: h.next(), HasContent: true, RespBody: strings.Repeat("x", 64<<10), Status: i, Done: true}, false, h.gen, h.gen)
	}
	sum := 0
	for i := range h.ring {
		sum += h.ring[i].size()
	}
	if len(h.ring) != hubKeep || h.size != sum || sum > contentMax || !h.ring[hubKeep-1].HasContent || h.ring[0].HasContent {
		t.Errorf("%d events, %d of %d bytes", len(h.ring), h.size, sum)
	}
	// Nobody looks any more.
	h.asked.Store(0)
	h.seen.Store(0)
	h.expire()
	if h.Content() || h.size != 0 || h.Watching() {
		t.Error("content is still kept")
	}
}

// Rules limited to a path apply to requests under it only, in both
// directions, and go by the path the app asked for.
func TestRulesByPath(t *testing.T) {
	in := func(site string, r content.Rule) content.Rule { r.Sites = []string{site}; return r }
	rules := []content.Rule{
		in("www.example.com/helloworld", rule("upload", "url", "/helloworld", "replace", "/moved", false)),
		in("www.example.com/helloworld", rule("download", "body", "hello", "replace", "BYE", false)),
		in("www.example.com/admin", rule("upload", "headers", "user-agent", "block", "", false)),
	}
	get := func(path string) (blocked bool, sent, body string, matches int) {
		x := exchange(rules, nil)
		req, _ := http.NewRequest("GET", "https://www.example.com"+path, nil)
		req.Header.Set("User-Agent", "t")
		if x.Request(req, "www.example.com") {
			return true, "", "", len(x.ev.Matches)
		}
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("hello there"))}
		x.Response(resp, "www.example.com")
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return false, req.URL.RequestURI(), string(b), len(x.ev.Matches)
	}
	// Under the path: the address is rewritten, and the answer's rule still
	// applies although the request now goes elsewhere.
	if blocked, sent, body, n := get("/helloworld/page?a=1"); blocked || sent != "/moved/page?a=1" || body != "BYE there" || n != 2 {
		t.Errorf("under the path: blocked %v, sent %q, body %q, %d rules matched", blocked, sent, body, n)
	}
	// Elsewhere on the site: untouched, also where the text would match.
	if blocked, sent, body, n := get("/other?next=/helloworld"); blocked || sent != "/other?next=/helloworld" || body != "hello there" || n != 0 {
		t.Errorf("another path: blocked %v, sent %q, body %q, %d rules matched", blocked, sent, body, n)
	}
	if blocked, _, body, _ := get("/helloworldwide"); blocked || body != "hello there" {
		t.Errorf("a longer name is another path: blocked %v, body %q", blocked, body)
	}
	if blocked, _, _, _ := get("/admin/users"); !blocked {
		t.Error("the rule for /admin did not block")
	}
}

// A viewer that is told of the events, as the router's is.
func TestSubscribe(t *testing.T) {
	h := &Hub{KeepAll: true}
	ask := func(path string) *Exchange {
		x := Begin(Options{Hub: h, Client: "192.168.1.9", Host: "a.example", Proto: "h2"})
		req, _ := http.NewRequest("GET", "https://a.example"+path, nil)
		req.Header.Set("Cookie", "secret")
		x.Request(req, "a.example")
		return x
	}
	ask("/before")
	v := h.Subscribe()
	<-v.Wake()
	if l := v.Events(); len(l) != 1 || l[0].Path != "/before" || !h.Watching() || h.Viewers() != 1 {
		t.Fatalf("%+v, %d viewers", l, h.Viewers())
	}
	h.SetContent(true)
	x := ask("/now")
	<-v.Wake()
	if l := v.Events(); len(l) != 1 || l[0].Path != "/now" || l[0].Client != "192.168.1.9" || len(l[0].ReqHeaders) != 1 || l[0].Done {
		t.Errorf("%+v", l)
	}
	h.seen.Store(0)
	if h.expire(); !h.Content() {
		t.Error("content dropped with a viewer open")
	}
	// What the viewer did not fetch yet is dropped too, and what an
	// exchange still holds does not come back with the next switch-on.
	ask("/waiting")
	h.SetContent(false)
	h.SetContent(true)
	x.Finish(nil)
	l := v.Events()
	if len(l) != 2 || !l[0].Done || l[0].Path != "/now" {
		t.Errorf("%+v", l)
	}
	for _, e := range l {
		if e.HasContent || e.ReqHeaders != nil {
			t.Errorf("after content off: %+v", e)
		}
	}
	for range 2 * hubKeep { // nobody fetches: traffic goes on
		x = ask("/more")
	}
	if l := v.Events(); len(l) != hubKeep {
		t.Errorf("%d events", len(l))
	}
	h.Clear()
	x.Finish(nil)
	if l := v.Events(); len(l) != 0 {
		t.Errorf("a cleared event came back: %+v", l)
	}
	v.Close()
	v.Close()
	if h.Watching() || h.Viewers() != 0 {
		t.Error("watching after the viewer left")
	}
}

// Events of another machine stand among this one's as they came.
func TestRemote(t *testing.T) {
	h := &Hub{KeepAll: true}
	mine := Begin(Options{Hub: h, Host: "old.example"})
	mine.publish()
	for i := range uint64(hubKeep) {
		h.Remote(Event{ID: i + 1})
	}
	mine.Finish(nil) // pushed out by now
	h.Remote(Event{ID: hubKeep, Done: true})
	Begin(Options{Hub: h, Host: "new.example"}).publish()
	h.Remote(Event{ID: 1}) // the other machine began again, with its clock set back
	l := h.After(0).Events
	if n := len(l); n != hubKeep || l[n-1].ID != 1|remoteIDs || l[n-2].Host != "new.example" || !l[n-3].Done || l[0].ID != 3|remoteIDs {
		t.Errorf("%d events, %+v ... %+v", n, l[0], l[max(0, n-3):])
	}
	if a, b := h.next(), h.next(); a < 1<<40 || b <= a || b >= remoteIDs {
		t.Errorf("IDs %d, %d", a, b)
	}
}

// Everything at once.
func TestHubRaces(t *testing.T) {
	h := &Hub{}
	var wg sync.WaitGroup
	for n := range 4 {
		wg.Go(func() {
			for i := range 300 {
				x := Begin(Options{Hub: h})
				x.ev.RespBody = strings.Repeat("x", 30<<10)
				x.publish()
				h.Remote(Event{ID: uint64(n*1000 + i), HasContent: true, ReqBody: "y"})
				x.Finish(nil)
			}
		})
	}
	for range 2 {
		wg.Go(func() {
			for i := range 100 {
				h.SetContent(i%3 != 0)
				v := h.Subscribe()
				v.Events()
				h.expire()
				if v.Close(); i%20 == 0 {
					h.Clear()
				}
				h.After(uint64(i))
			}
		})
	}
	wg.Wait()
	sum := 0
	for i := range h.ring {
		sum += h.ring[i].size()
	}
	if h.size != sum || sum > contentMax || len(h.ring) > hubKeep || h.keep != (h.off != nil) {
		t.Errorf("size %d, really %d, %d events", h.size, sum, len(h.ring))
	}
	h.SetContent(false)
}

func TestOptions(t *testing.T) {
	routed := 0
	h := &Hub{}
	x := Begin(Options{Hub: h, AllEncodings: true, Policy: "Work", Route: func() { routed++ },
		Rules: compile([]content.Rule{rule("upload", "url", "a", content.Route, "", false)}),
		Decoder: func(enc string, r io.Reader) io.ReadCloser {
			if enc != "same" {
				return nil
			}
			return io.NopCloser(r)
		}})
	x.content = true
	req, _ := http.NewRequest("GET", "https://a.example/banana", nil)
	req.Header.Set("Accept-Encoding", "br")
	x.Request(req, "a.example")
	if routed != 1 || h.Counters().Routed != 5 || x.ev.Matches[0].Policy != "Work" || req.Header.Get("Accept-Encoding") != "br" {
		t.Errorf("routed %d, %+v, %+v, %v", routed, h.Counters(), x.ev, req.Header)
	}
	res := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"same"}}, Body: io.NopCloser(strings.NewReader("text"))}
	x.Response(res, "a.example")
	io.Copy(io.Discard, res.Body)
	if x.ev.RespBody != "text" {
		t.Errorf("%+v", x.ev)
	}
	x = Begin(Options{}) // nothing to keep it in
	x.Request(req, "a.example")
	x.Finish(nil)
}

// Parts are not kept, and who looks only once the picture is on its way sees it, too.
func TestPicturesLate(t *testing.T) {
	h := &Hub{}
	h.Pictures(100)
	h.SetContent(true)
	raw := encode(t, "gzip", "picture")
	for name, c := range map[string]struct {
		h    http.Header
		body []byte
		want int
	}{
		"whole":    {http.Header{"Content-Encoding": {"gzip"}}, raw, 7},
		"cut gzip": {http.Header{"Content-Encoding": {"gzip"}}, raw[:len(raw)-4], 0},
		"a range":  {http.Header{"Content-Range": {"bytes 0-8/5000"}}, []byte("123456789"), 0},
	} {
		x := exchange(nil, h)
		get, _ := http.NewRequest("GET", "https://www.example.com/", nil)
		x.Request(get, "www.example.com")
		c.h.Set("Content-Type", "image/png")
		resp := &http.Response{StatusCode: 200, Header: c.h, Body: io.NopCloser(bytes.NewReader(c.body))}
		x.Response(resp, "www.example.com")
		if h.Watching() || x.told {
			t.Fatal("somebody watches")
		}
		v := h.Subscribe()
		_, _ = io.ReadAll(resp.Body)
		if e, _ := h.Event(x.ev.ID); len(e.RespImage) != c.want {
			t.Errorf("%s: %d", name, len(e.RespImage))
		}
		v.Close()
	}
}

func TestPictures(t *testing.T) {
	const most = 40 << 10
	h := &Hub{}
	h.Pictures(most)
	h.After(0)
	answer := func(size int, known bool, enc string) uint64 {
		t.Helper()
		x := exchange([]content.Rule{rule("download", "body", "x", "block", "", false)}, h)
		get, _ := http.NewRequest("GET", "https://www.example.com/", nil)
		x.Request(get, "www.example.com")
		pic := bytes.Repeat([]byte("x"), size)
		raw := encode(t, enc, string(pic))
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/png"}}, Body: io.NopCloser(bytes.NewReader(raw))}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		if known {
			resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		}
		if x.Response(resp, "www.example.com") {
			t.Fatal("blocked")
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
		return x.ev.ID
	}
	kept := func(id uint64) int {
		e, _ := h.Event(id)
		return len(e.RespImage)
	}
	if id := answer(100, true, ""); kept(id) != 0 {
		t.Fatal("kept without being asked to")
	}
	h.SetContent(true)
	for _, known := range []bool{true, false} {
		if n := kept(answer(most, known, "")); n != most {
			t.Errorf("known %v: %d", known, n)
		}
		if n := kept(answer(most+1, known, "")); n != 0 {
			t.Errorf("known %v, too large: %d", known, n)
		}
	}
	// It is unpacked no further than it is kept.
	if n := kept(answer(5<<20, true, "gzip")); n != 0 {
		t.Errorf("a packed one: %d", n)
	}
	first := answer(most, false, "gzip")
	for range roomFor - 1 {
		answer(most, true, "")
	}
	if kept(first) != most {
		t.Error("gone too early")
	}
	answer(1, true, "")
	if e, _ := h.Event(first); e.RespImage != nil || !e.HasContent || len(e.RespHeaders) == 0 {
		t.Errorf("%+v", e)
	}
	if h.kept != (roomFor-1)*most+1 {
		t.Errorf("%d bytes counted", h.kept)
	}
	// All the room is given back.
	x := exchange(nil, h)
	req, _ := http.NewRequest("POST", "https://www.example.com/", bytes.NewReader(make([]byte, 9)))
	req.Header.Set("Content-Type", "image/webp")
	x.Request(req, "www.example.com")
	_, _ = io.ReadAll(req.Body)
	x.Finish(nil)
	if e, _ := h.Event(x.ev.ID); len(e.ReqImage) != 9 {
		t.Errorf("%+v", e)
	}
	for range 2 * roomFor {
		if kept(answer(most, false, "")) != most {
			t.Fatal("no room")
		}
	}
	// Those sent count while the site has not answered yet.
	var waiting []*Exchange
	for range 3 * roomFor {
		x := exchange(nil, h)
		req, _ := http.NewRequest("POST", "https://www.example.com/", bytes.NewReader(make([]byte, most)))
		req.Header.Set("Content-Type", "image/png")
		x.Request(req, "www.example.com")
		_, _ = io.ReadAll(req.Body)
		waiting = append(waiting, x)
	}
	if last := waiting[len(waiting)-1]; h.kept != roomFor*most || last.ev.ReqImage != nil {
		t.Errorf("%d bytes counted", h.kept)
	} else if last.Finish(nil); kept(last.ev.ID) != 0 {
		t.Error("an answer")
	} else if e, _ := h.Event(last.ev.ID); len(e.ReqImage) != most || !e.Done {
		t.Error("lost with the answer")
	}
	// One that is cut off shows nothing; one closed at its known end does.
	for _, c := range []struct {
		length string
		err    error
		want   int
	}{{"", io.ErrUnexpectedEOF, 0}, {"9", nil, 9}, {"10", nil, 0}} {
		x := exchange(nil, h)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/png"}, "Content-Length": {c.length}},
			Body: io.NopCloser(io.MultiReader(bytes.NewReader(make([]byte, 9)), iotest.ErrReader(c.err)))}
		req, _ := http.NewRequest("GET", "https://www.example.com/", nil)
		x.Request(req, "www.example.com")
		x.Response(resp, "www.example.com")
		_, _ = io.ReadFull(resp.Body, make([]byte, 9))
		if c.err != nil {
			_, _ = io.ReadAll(resp.Body)
		}
		_ = resp.Body.Close()
		if n := kept(x.ev.ID); n != c.want {
			t.Errorf("%+v: %d", c, n)
		}
	}
	h.SetContent(false)
	if h.kept != 0 || h.size != 0 {
		t.Errorf("%d %d left", h.kept, h.size)
	}
}
