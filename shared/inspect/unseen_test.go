package inspect

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// KeepUnseen: requests are there though nobody looked, but never what is in them.
func TestUnseen(t *testing.T) {
	h := &Hub{}
	h.KeepUnseen(true)
	ask := func(path string) {
		req, _ := http.NewRequest("POST", "https://site.test"+path, strings.NewReader("secret=1"))
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("Accept-Encoding", "br, gzip")
		x := Begin(Options{Hub: h, Host: "site.test"})
		x.Request(req, "site.test")
		if got := req.Header.Get("Accept-Encoding"); (got == "br, gzip") == h.Content() {
			t.Fatalf("asked for %q, contents kept: %v", got, h.Content())
		}
		io.Copy(io.Discard, req.Body)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}, "Set-Cookie": {"secret=2"}}, Body: io.NopCloser(strings.NewReader("secret=3")), ContentLength: 8}
		x.Response(resp, "site.test")
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	bare := func(id uint64) {
		t.Helper()
		e, ok := h.Event(id)
		if b, _ := json.Marshal(e); !ok || e.HasContent || strings.Contains(string(b), "secret") {
			t.Fatalf("%v %s", ok, b)
		}
	}
	ask("/before")
	if h.Watching() || !h.Looks() {
		t.Fatal("nobody is there")
	}
	l := h.After(0)
	if len(l.Events) != 1 || l.Events[0].Path != "/before" || l.Events[0].Status != 200 || !l.Events[0].Done || l.Events[0].Sent != 8 || l.Events[0].Recv != 8 {
		t.Fatalf("%+v", l)
	}
	bare(l.Events[0].ID)
	h.SetContent(true)
	ask("/kept")
	l = h.After(0)
	if e, _ := h.Event(l.Events[1].ID); len(l.Events) != 2 || e.RespBody != "secret=3" {
		t.Fatalf("%+v", e)
	}
	h.SetContent(false)
	if l = h.After(0); len(l.Events) != 2 || h.size != 0 {
		t.Fatalf("%+v, %d bytes", l, h.size)
	}
	bare(l.Events[1].ID)
	h.publish(Event{ID: 1, Path: "/rule", Matches: []Match{{}}}, false, 0, 0)
	h.KeepUnseen(false)
	h.asked.Store(0) // the viewer left
	ask("/after")
	if l = h.After(0); len(l.Events) != 1 || l.Events[0].Path != "/rule" {
		t.Fatalf("%+v", l)
	}
	ask("/there")
	if l = h.After(0); len(l.Events) != 2 || l.Events[1].Path != "/there" || l.Events[1].HasContent {
		t.Fatalf("%+v", l)
	}
}
