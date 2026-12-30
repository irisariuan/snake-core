package inspect

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/extension"
)

// What came is kept beside what was passed on, only where it was changed, and
// goes with the rest of the contents.
func TestBefore(t *testing.T) {
	run := func(h *Hub, rules ...content.Rule) Event {
		x := exchange(rules, h)
		u, _ := url.Parse("/a?x=1")
		req := &http.Request{Method: "GET", URL: u, Header: http.Header{"X-A": {"1"}}, Body: http.NoBody}
		x.Request(req, "www.example.com")
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, ContentLength: -1,
			Body: io.NopCloser(oneByte{strings.NewReader("one two " + strings.Repeat("z", content.CaptureLimit))})}
		x.Response(resp, "www.example.com")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		ev, _ := h.Event(h.Has(nil)[len(h.Has(nil))-1])
		return ev
	}
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)

	if ev := run(h, rule("download", "body", "none", "replace", "x", false), rule("upload", "headers", "one", "replace", "x", false)); ev.Before != nil || ev.Compares {
		t.Errorf("nothing was changed: %+v", ev.Before)
	}
	ev := run(h, rule("download", "body", "two", "replace", "2", false), rule("upload", "headers", "x-a: 1", "replace", "x-a: 9", false), rule("upload", "url", "x=1", "replace", "x=2", false))
	b := ev.Before
	if b == nil || !ev.Compares || ev.Went != "/a?x=2" || ev.Path != "/a?x=1" || strings.Join(b.ReqHeaders, "") != "x-a: 1" || b.RespHeaders != nil || b.ReqBody != nil {
		t.Fatalf("%+v", ev)
	}
	if b.RespBody == nil || !b.RespBody.Cut || !strings.HasPrefix(b.RespBody.Text, "one two z") || len(b.RespBody.Text) != content.CaptureLimit || !strings.HasPrefix(ev.RespBody, "one 2 z") {
		t.Errorf("%.20q %.20q", b.RespBody.Text, ev.RespBody)
	}
	size := 0
	for i := range h.ring {
		size += h.ring[i].size()
	}
	if h.size != size {
		t.Errorf("counted %d of %d", h.size, size)
	}
	h.SetContent(false)
	if ev, _ := h.Event(ev.ID); ev.Before != nil || ev.Compares || h.size != 0 {
		t.Errorf("it is still there: %d", h.size)
	}
	h.Clear()
	if ev := run(h, rule("download", "body", "two", "replace", "2", false)); ev.Before != nil {
		t.Error("kept without contents")
	}
}

// Nobody read a body that an extension put its own in place of.
func TestCameMissing(t *testing.T) {
	e := Event{Status: 200, RespBody: "made by it", ReqBody: "mine", Before: &Before{RespBody: bodyBefore(nil), ReqBody: bodyBefore(new(string))}}
	if s, _ := e.Answer(true); s.Body != "" || s.State != BodyMissing {
		t.Errorf("%+v", s)
	}
	if s := e.Request(true); s.Body != "" || s.State != "" {
		t.Errorf("%+v", s)
	}
}

func TestCameLongPath(t *testing.T) {
	h := &Hub{KeepAll: true}
	h.SetContent(true)
	defer h.SetContent(false)
	long := "/" + strings.Repeat("a", 2*pathMax)
	for _, c := range []struct {
		path, before string
		want         error
	}{{"/short", long, errLongPath}, {long, "/short", nil}, {long, "", errLongPath}, {"/short", "", nil}} {
		x := exchange(nil, h)
		u, _ := url.Parse(c.path)
		x.Request(&http.Request{Method: "GET", URL: u, Header: http.Header{}, Body: http.NoBody}, "www.example.com")
		id := h.Has(nil)[len(h.Has(nil))-1]
		h.mu.Lock()
		for i := range h.ring {
			if h.ring[i].ID == id && c.before != "" {
				h.ring[i].Before = &Before{Path: c.before}
			}
		}
		h.mu.Unlock()
		if _, _, _, _, err := h.Came(id, 100); err != c.want {
			t.Errorf("%.9s %.9s: %v", c.path, c.before, err)
		}
	}
}

// putsPicture has each body be a picture that the viewer does not keep.
type putsPicture struct{ room extension.Room }

func (p *putsPicture) put(m extension.Message) (extension.Change, error) {
	new := "new"
	m.Headers = map[string][]string{"content-type": {"application/octet-stream"}}
	m.Body = &new
	return extension.Change{Message: m, Data: new}, nil
}

func (p *putsPicture) Request(_ string, m extension.Message) (extension.Change, error) {
	return p.put(m)
}
func (p *putsPicture) Answer(_ string, m extension.Message) (extension.Change, error) {
	return p.put(m)
}
func (p *putsPicture) Ready(string, string) error { return nil }
func (p *putsPicture) WebSocket(string, extension.SocketMessage) (c extension.SocketChange, err error) {
	return
}
func (p *putsPicture) Watches(string) bool            { return false }
func (p *putsPicture) Missed(string)                  {}
func (p *putsPicture) Bodies() (int, *extension.Room) { return 1 << 20, &p.room }

// A body that was put in place and not kept is not known. One that was taken
// out is, also where bodies go to files.
func TestBodyPutInPlace(t *testing.T) {
	free := uint64(1 << 40)
	files, _ := stored(t, &free)
	files.KeepUpTo(-1)
	defer files.SetContent(false)
	memory := &Hub{KeepAll: true}
	memory.SetContent(true)
	defer memory.SetContent(false)
	for _, h := range []*Hub{files, memory} {
		for _, asks := range []bool{true, false} {
			var rules []*content.Rule
			for _, d := range []string{content.Upload, content.Download} {
				r := rule(d, "body", "one", "replace", "", false)
				if asks {
					r = content.Rule{Direction: d, Where: content.Whole, Action: content.Extension, Run: &content.Run{Name: "x"}}
				}
				rules = append(rules, compile([]content.Rule{r})...)
			}
			x := Begin(Options{Hub: h, Host: "a.example", Rules: rules, Extensions: &putsPicture{}})
			req, _ := http.NewRequest("POST", "https://a.example/x", strings.NewReader("one"))
			req.Header.Set("Content-Type", "text/plain")
			x.Request(req, "a.example")
			sent, _ := io.ReadAll(req.Body)
			resp := &http.Response{StatusCode: 200, ContentLength: 3, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("one"))}
			x.Response(resp, "a.example")
			got, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			h.Flush(5 * time.Second)
			ev, _ := h.Event(x.ev.ID)
			answer, _ := ev.Answer(false)
			came, _ := ev.Answer(true)
			want := ""
			if asks {
				want = BodyMissing
			}
			if r := ev.Request(false); r.State != want || answer.State != want || came.Body != "one" || ev.Request(true).Body != "one" || asks != (string(sent)+string(got) == "newnew") {
				t.Errorf("files %v, extension %v: %+v %+v %+v", h == files, asks, r, answer, came)
			}
		}
	}
}
