package inspect

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/content"
)

func stored(t *testing.T, free *uint64) (*Hub, func() int) {
	h, dir := &Hub{}, t.TempDir()
	h.Pictures(1 << 10)
	h.Files(&content.Store{Dir: func() (string, error) { return os.MkdirTemp(dir, "live-*") }, Free: func(string) (uint64, error) { return *free, nil }}, 32<<10)
	h.SetContent(true)
	h.After(0)
	return h, func() int {
		all, _ := filepath.Glob(filepath.Join(dir, "*", "*"))
		return len(all)
	}
}

func fetch(h *Hub, rules []*content.Rule, mt, body string, read int64) Event {
	x := Begin(Options{Hub: h, Host: "a.example", Rules: rules})
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	resp := &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Header: http.Header{"Content-Type": {mt}}, Body: io.NopCloser(strings.NewReader(body))}
	x.Response(resp, "a.example")
	_, _ = io.CopyN(io.Discard, resp.Body, read)
	resp.Body.Close()
	e, _ := h.Event(x.ev.ID)
	return e
}

func TestWholeBodies(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	long := strings.Repeat("snäke ", 500_000) // more than rules look at
	all := int64(len(long))
	whole := func(e Event) string {
		b, ok := h.Body(e.ID, false)
		if !ok {
			return ""
		}
		s, _ := io.ReadAll(io.NewSectionReader(b, 0, b.Size))
		return string(s)
	}

	h.KeepUpTo(-1)
	e := fetch(h, nil, "text/plain", long, all+1)
	if e.RespWhole == nil || e.RespWhole.Size != all || e.RespWhole.Cut || !e.RespCut || !strings.HasPrefix(long, e.RespBody) || len(e.RespBody) < 32<<10-4 || whole(e) != long {
		t.Fatalf("%+v %d", e.RespWhole, len(e.RespBody))
	}
	if e = fetch(h, nil, "application/zip", "PK"+long, all+3); e.RespBody != "" || e.RespImage != nil || whole(e) != "PK"+long {
		t.Fatalf("%+v", e.RespWhole)
	}
	if e = fetch(h, nil, "image/png", "\x89PNG", 9); string(e.RespImage) != "\x89PNG" || files() != 2 {
		t.Fatalf("%+v, %d files", e.RespWhole, files())
	}
	if e = fetch(h, nil, "image/png", long, all+1); e.RespImage != nil || whole(e) != long {
		t.Fatalf("%+v", e.RespWhole)
	}
	// Blocked at its start: the viewer has what came, and nothing is left over.
	stop := compile([]content.Rule{{Direction: "download", Where: "body", Pattern: "snäke", Action: "block"}})
	if e = fetch(h, stop, "text/plain", long, all+1); e.Blocked == "" || !e.RespWhole.Cut || !strings.HasPrefix(long, whole(e)) || whole(e) == "" || files() != 4 {
		t.Fatalf("%+v, %d files", e.RespWhole, files())
	}

	h.KeepUpTo(100_001)
	if e = fetch(h, nil, "text/plain", long, all+1); whole(e) != long[:100_001] || !e.RespWhole.Cut {
		t.Fatalf("%+v", e.RespWhole)
	}
	// A body still on its way when all is cleared is not kept.
	x := Begin(Options{Hub: h, Host: "a.example"})
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(long))}
	x.Response(resp, "a.example")
	_, _ = io.CopyN(io.Discard, resp.Body, 90_000)
	h.Clear()
	if files() != 0 {
		t.Fatal("cleared, and files are there")
	}
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != all-90_000 || files() != 0 {
		t.Fatal(n, err, files())
	}
	// Without room on the disk only the start is kept.
	free = 1 << 30
	h.KeepUpTo(-1)
	if e = fetch(h, nil, "text/plain", long, all+1); e.RespWhole.Size != 64<<10 || !e.RespWhole.Cut || files() != 0 {
		t.Fatalf("%+v", e.RespWhole)
	}
	free = 1 << 40
	for range hubKeep + 10 {
		fetch(h, nil, "text/plain", long[:9000], 9001)
	}
	if files() != hubKeep || h.size > contentMax {
		t.Fatal(files(), h.size)
	}
	h.SetContent(false)
	if files() != 0 || h.size != 0 {
		t.Fatal(files(), h.size)
	}
}
