package inspect

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
)

// stream is an exchange whose answer the test writes, while an app reads it.
type stream struct {
	x    *Exchange
	site *io.PipeWriter
	over chan struct{} // the app has all of it
}

func openStream(t *testing.T, h *Hub, rules []*content.Rule, headers http.Header) stream {
	t.Helper()
	x := Begin(Options{Hub: h, Host: "a.example", Rules: rules})
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	r, w := io.Pipe()
	resp := &http.Response{StatusCode: 200, ContentLength: -1, Header: headers, Body: r}
	if x.Response(resp, "a.example") {
		t.Fatal("blocked")
	}
	s := stream{x, w, make(chan struct{})}
	go func() {
		defer close(s.over)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
	t.Cleanup(func() { w.Close(); <-s.over })
	return s
}

func (s stream) say(t *testing.T, text string) {
	t.Helper()
	if _, err := s.site.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
}

// until waits for a state of the event.
func (s stream) until(t *testing.T, h *Hub, what string, ok func(Event) bool) Event {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for {
		e, _ := h.Event(s.x.ev.ID)
		if ok(e) {
			return e
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %+v", what, e)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// sizeFits: what came in parts is counted once.
func sizeFits(t *testing.T, h *Hub) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for i := range h.ring {
		n += h.ring[i].size()
	}
	if h.size != n {
		t.Errorf("size %d, not %d", h.size, n)
	}
}

func eventStream() http.Header { return http.Header{"Content-Type": {"text/event-stream"}} }

func TestStreamShowsWhileItComes(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	s := openStream(t, h, nil, eventStream())
	// Before anything came.
	e, _ := h.Event(s.x.ev.ID)
	if e.Status != 200 || !e.Stream || e.Done || !slices.Equal(e.RespHeaders, []string{"content-type: text/event-stream"}) {
		t.Fatalf("%+v", e)
	}
	s.say(t, "data: 1\n\n")
	e = s.until(t, h, "the first", func(e Event) bool { return e.RespBody != "" })
	if e.RespBody != "data: 1\n\n" || e.Recv != 9 || e.Done || !e.RespCut || !e.RespMore {
		t.Fatalf("%+v", e)
	}
	seq := h.After(0).Seq
	s.say(t, "data: \xc3") // half a letter
	s.until(t, h, "the second", func(e Event) bool { return e.RespBody == "data: 1\n\ndata: " })
	if l := h.After(seq); len(l.Events) != 1 || !l.Events[0].Stream {
		t.Fatalf("not told: %+v", l)
	}
	s.say(t, "\xa4\n\n")
	s.site.Close()
	<-s.over
	if e, _ = h.Event(s.x.ev.ID); !e.Done || !e.Stream || e.RespCut || e.RespMore || e.RespBody != "data: 1\n\ndata: ä\n\n" {
		t.Fatalf("%+v", e)
	}
	sizeFits(t, h)
	// Longer than the start of other texts.
	s = openStream(t, h, nil, eventStream())
	s.say(t, strings.Repeat("x", content.CaptureLimit+1))
	s.until(t, h, "a long one", func(e Event) bool { return len(e.RespBody) == content.CaptureLimit+1 && e.RespMore })
	s.say(t, strings.Repeat("x", content.StreamLimit))
	s.until(t, h, "its start", func(e Event) bool { return len(e.RespBody) == content.StreamLimit && e.RespCut && !e.RespMore })
}

func TestStreamCompressed(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	head := eventStream()
	head.Set("Content-Encoding", "gzip")
	s := openStream(t, h, nil, head)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte("data: 1\n\n"))
	_ = z.Flush()
	s.say(t, b.String())
	s.until(t, h, "compressed", func(e Event) bool { return e.RespBody == "data: 1\n\n" })
}

func TestStreamEdited(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	s := openStream(t, h, compile([]content.Rule{rule("download", "body", "one", "replace", "two", false)}), eventStream())
	s.say(t, "data: one\n\n")
	e := s.until(t, h, "edited", func(e Event) bool { return e.RespBody != "" && e.Before != nil })
	if e.RespBody != "data: two\n\n" || e.Before.RespBody == nil || e.Before.RespBody.Text != "data: one\n\n" || !e.Edited {
		t.Fatalf("%+v %+v", e, e.Before)
	}
	s.say(t, "data: one\n\n")
	s.site.Close()
	<-s.over
	if e, _ = h.Event(s.x.ev.ID); e.Before.RespBody.Text != "data: one\n\ndata: one\n\n" || e.RespBody != "data: two\n\ndata: two\n\n" {
		t.Fatalf("%+v %+v", e, e.Before)
	}
}

// What a rule blocks does not show the part before it as all there was.
func TestStreamBlocked(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	h.KeepUpTo(-1)
	s := openStream(t, h, compile([]content.Rule{rule("download", "body", "secret", "block", "", false)}), eventStream())
	s.say(t, "data: "+strings.Repeat("y", 8<<10))
	s.until(t, h, "so far", func(e Event) bool { return e.RespWhole != nil && e.RespWhole.Size > 0 })
	_, _ = s.site.Write([]byte("a secret"))
	<-s.over
	e := s.until(t, h, "blocked", func(e Event) bool { return e.Done && strings.HasSuffix(e.RespBody, "a secret") })
	if e.Blocked != "download" || files() != 1 {
		t.Errorf("%q, %d files", e.Blocked, files())
	}
}

func TestStreamInTheStore(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	h.KeepUpTo(-1)
	s := openStream(t, h, nil, eventStream())
	s.say(t, "data: 1\n\n")
	e := s.until(t, h, "in memory", func(e Event) bool { return e.RespBody == "data: 1\n\n" })
	if e.RespWhole == nil || e.RespWhole.Size != 9 {
		t.Fatalf("%+v", e.RespWhole)
	}
	long := strings.Repeat("z", 10<<10)
	s.say(t, long)
	s.until(t, h, "in a file", func(e Event) bool { return e.RespBody == "data: 1\n\n"+long })
	s.say(t, "end")
	s.site.Close()
	<-s.over
	s.until(t, h, "all", func(e Event) bool { return e.Done && e.RespBody == "data: 1\n\n"+long+"end" })
	sizeFits(t, h)
	if files() != 1 {
		t.Errorf("%d files", files())
	}
	// Cleared while it comes: nothing of it is kept, before or after.
	s = openStream(t, h, nil, eventStream())
	s.say(t, long)
	s.until(t, h, "another", func(e Event) bool { return e.RespWhole != nil })
	h.Clear()
	s.say(t, long)
	time.Sleep(progressEvery + 100*time.Millisecond)
	if l := h.After(0); len(l.Events) != 0 || files() != 0 {
		t.Errorf("%d events, %d files", len(l.Events), files())
	}
}

// Contents switched off take what came with them, and the stream goes on.
func TestStreamContentOff(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	s := openStream(t, h, nil, eventStream())
	s.say(t, "data: 1\n\n")
	s.until(t, h, "with contents", func(e Event) bool { return e.RespBody != "" })
	h.SetContent(false)
	s.say(t, "data: 2\n\n")
	e := s.until(t, h, "without", func(e Event) bool { return e.Recv == 18 })
	if e.RespBody != "" || e.RespHeaders != nil || e.HasContent {
		t.Fatalf("%+v", e)
	}
}

func TestStreamStays(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	s := openStream(t, h, nil, eventStream())
	for range hubKeep + 10 {
		fetch(h, nil, "text/plain", "a", 2)
	}
	if e, ok := h.Event(s.x.ev.ID); !ok || e.Done {
		t.Fatal("the open stream left the list")
	}
}

// One that does not say how long it is, and goes on.
func TestStreamByTime(t *testing.T) {
	h := &Hub{}
	h.After(0)
	s := openStream(t, h, nil, http.Header{"Content-Type": {"application/grpc"}})
	if e, _ := h.Event(s.x.ev.ID); e.Stream || e.Status != 200 {
		t.Fatalf("%+v", e)
	}
	s.x.mu.Lock()
	s.x.answerAt = s.x.answerAt.Add(-streamAfter)
	s.x.mu.Unlock()
	s.say(t, "x")
	s.until(t, h, "after a while", func(e Event) bool { return e.Stream && e.Recv == 1 })
}

// Nobody watches: nothing is timed or kept.
func TestStreamUnseen(t *testing.T) {
	h := &Hub{}
	s := openStream(t, h, nil, eventStream())
	s.say(t, "data: 1\n\n")
	s.say(t, "data: 2\n\n") // the first was counted
	s.x.mu.Lock()
	tick := s.x.tick
	s.x.mu.Unlock()
	if tick != nil || len(h.Has(nil)) != 0 {
		t.Error("it is followed")
	}
	h.After(0) // now somebody does
	s.say(t, "data: 3\n\n")
	s.until(t, h, "opened later", func(e Event) bool { return e.Stream && e.Recv == 27 })
}

// Room for newer contents is not made by deleting a body that is still written.
func TestDownloadKeepsItsBody(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	h.KeepUpTo(-1)
	s := openStream(t, h, nil, http.Header{"Content-Type": {"text/plain"}})
	long := strings.Repeat("d", 20_000)
	s.say(t, long)
	s.until(t, h, "so far", func(e Event) bool { return e.RespWhole != nil && e.RespWhole.Cut && e.RespMore })
	h.KeepUpTo(0)
	for range 80 {
		fetch(h, nil, "text/plain", strings.Repeat("a", content.CaptureLimit), content.CaptureLimit+1)
	}
	sizeFits(t, h)
	s.say(t, "!")
	s.site.Close()
	<-s.over
	s.until(t, h, "all of it", func(e Event) bool {
		return e.Done && e.RespWhole != nil && e.RespWhole.Size == 20_001 && !e.RespWhole.Cut && e.RespBody == long+"!"
	})
	if files() != 1 {
		t.Errorf("%d files", files())
	}
	sizeFits(t, h)
}

// An upload that ended midway is not taken for a whole one.
func TestUploadBrokenOff(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	x := Begin(Options{Hub: h, Host: "a.example"})
	r, w := io.Pipe()
	req, _ := http.NewRequest("POST", "https://a.example/x", r)
	req.ContentLength = 1000
	req.Header.Set("Content-Type", "application/json")
	x.Request(req, "a.example")
	go io.Copy(io.Discard, req.Body)
	_, _ = w.Write([]byte(`{"a":1,`))
	s := stream{x: x}
	s.until(t, h, "so far", func(e Event) bool { return e.ReqBody != "" && e.ReqMore })
	x.Finish(io.ErrUnexpectedEOF)
	e, _ := h.Event(x.ev.ID)
	d, err := e.Draft()
	if err != nil || !e.ReqCut || e.ReqMore || d.BodyState != BodyCut {
		t.Errorf("%+v %q %v", e, d.BodyState, err)
	}
	w.Close()
}

// An upload that is over says so before its answer comes.
func TestUploadOver(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	x := Begin(Options{Hub: h, Host: "a.example"})
	r, w := io.Pipe()
	req, _ := http.NewRequest("POST", "https://a.example/x", r)
	req.Header.Set("Content-Type", "text/plain")
	x.Request(req, "a.example")
	go io.Copy(io.Discard, req.Body)
	_, _ = w.Write([]byte("one "))
	s := stream{x: x}
	s.until(t, h, "so far", func(e Event) bool { return e.ReqMore })
	_, _ = w.Write([]byte("two"))
	w.Close()
	s.until(t, h, "over", func(e Event) bool { return e.ReqBody == "one two" && !e.ReqCut && !e.ReqMore })
	x.Finish(nil)
}

func TestPictureSoFar(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	h.KeepUpTo(-1)
	s := openStream(t, h, nil, http.Header{"Content-Type": {"image/png"}})
	s.say(t, "\x89PNG\r\n\x1a\n...")
	if e := s.until(t, h, "so far", func(e Event) bool { return e.RespWhole != nil }); e.RespImage != nil {
		t.Error("a part of a picture shows")
	}
}

// Once nobody watches, or it was cleared, nothing goes on for the viewer.
func TestStreamLeft(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	s := openStream(t, h, nil, eventStream())
	s.say(t, "data: 1\n\n")
	s.until(t, h, "so far", func(e Event) bool { return e.RespBody != "" })
	quiet := func(what string) {
		t.Helper()
		s.say(t, "data: 2\n\n")
		s.say(t, "data: 2\n\n") // the one before was counted
		s.x.mu.Lock()
		defer s.x.mu.Unlock()
		if s.x.tick != nil {
			t.Error(what)
		}
	}
	h.asked.Store(0)
	quiet("nobody watches")
	h.After(0)
	h.Clear()
	s.say(t, "data: 3\n\n")
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s.x.mu.Lock()
		lost := s.x.lost
		s.x.mu.Unlock()
		if lost {
			break
		}
		if time.Now().After(end) {
			t.Fatal("it does not know that it was cleared")
		}
	}
	quiet("cleared")
}

func TestStreamTypes(t *testing.T) {
	h := &Hub{Streams: 100}
	h.SetContent(true)
	h.After(0)
	for _, mt := range []string{"application/x-ndjson", "application/ndjson", "application/jsonl", "application/json-seq", "application/connect+json", "application/connect+proto"} {
		s := openStream(t, h, nil, http.Header{"Content-Type": {mt}})
		s.say(t, strings.Repeat("1", 200))
		s.until(t, h, mt, func(e Event) bool { return e.Stream && len(e.RespBody)+len(e.RespData) == 100 && !e.RespMore })
	}
}

// A request whose contents made room for others while it waits is shown as one
// without, and is not sent again without its headers.
func TestWaitsWithoutContents(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.After(0)
	x := Begin(Options{Hub: h, Host: "a.example"})
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	req.Header.Set("Authorization", "secret")
	x.Request(req, "a.example")
	for range contentMax/content.CaptureLimit + 1 {
		h.publish(Event{ID: h.next(), HasContent: true, Stream: true, RespMore: true, RespBody: strings.Repeat("x", content.CaptureLimit)}, false, h.gen, h.gen)
	}
	sizeFits(t, h)
	e, _ := h.Event(x.ev.ID)
	if _, err := e.Draft(); err == nil || e.HasContent {
		t.Errorf("%v %+v", err, e)
	}
	if l := h.After(0); l.Events[0].HasContent {
		t.Error("the list says that it has contents")
	}
	x.Finish(nil)
	if e, _ = h.Event(x.ev.ID); !e.HasContent || len(e.ReqHeaders) != 1 {
		t.Errorf("%+v", e)
	}
}
