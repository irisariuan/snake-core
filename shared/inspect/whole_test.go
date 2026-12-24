package inspect

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/content"
)

func stored(t *testing.T, free *uint64) (*Hub, func() int) {
	h, dir := &Hub{}, t.TempDir()
	h.Pictures(1 << 10)
	h.Files(&content.Store{Dir: func() (string, error) { return os.MkdirTemp(dir, "live-*") }, Free: func(string) (uint64, error) { return *free, nil }}, 32<<10)
	h.SetContent(true)
	h.After(0)
	return h, func() int {
		h.Flush(5 * time.Second)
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
	h.Flush(5 * time.Second)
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

func begin(h *Hub, body io.Reader) (*Exchange, func()) {
	x := Begin(Options{Hub: h, Host: "a.example"})
	req, _ := http.NewRequest("GET", "https://a.example/x", nil)
	x.Request(req, "a.example")
	return x, func() {
		resp := &http.Response{StatusCode: 200, ContentLength: -1, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(body)}
		x.Response(resp, "a.example")
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// An answer that comes after contents were dropped is not kept, wherever its
// request was then.
func TestNothingAfterClear(t *testing.T) {
	free := uint64(1 << 40)
	h, files := stored(t, &free)
	h.KeepUpTo(-1)
	for name, drop := range map[string]func(){"clear": h.Clear, "off": func() { h.SetContent(false) }, "off and on": func() { h.SetContent(false); h.SetContent(true) }, "stop": h.Stop} {
		h.SetContent(true)
		h.After(0)
		r, w := io.Pipe()
		_, answer := begin(h, r)
		drop()
		done := make(chan struct{})
		go func() { defer close(done); answer() }()
		_, _ = w.Write(make([]byte, 100_000))
		if n := files(); n != 0 {
			t.Errorf("%s: %d files", name, n)
		}
		w.Close()
		<-done
		if n := files(); n != 0 {
			t.Errorf("%s: %d files at the end", name, n)
		}
	}
}

// Many bodies at once leave room on the disk, too.
func TestDiskKeepsRoom(t *testing.T) {
	h, dir := &Hub{}, t.TempDir()
	const room = 40 << 20
	used := func() (n uint64) {
		all, _ := filepath.Glob(filepath.Join(dir, "*", "*"))
		for _, f := range all {
			if i, err := os.Stat(f); err == nil {
				n += uint64(i.Size())
			}
		}
		return n
	}
	h.Files(&content.Store{Dir: func() (string, error) { return os.MkdirTemp(dir, "live-*") }, Free: func(string) (uint64, error) { return 1<<30 + room - used(), nil }}, 32<<10)
	h.SetContent(true)
	h.After(0)
	h.KeepUpTo(-1)
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() { _, answer := begin(h, io.LimitReader(zeros{}, 5<<20)); answer() })
	}
	all.Wait()
	h.Flush(10 * time.Second)
	if n := used(); n > room || n < room/4 {
		t.Fatalf("%d MB used", n>>20)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// A disk that hangs holds up nothing for long.
func TestSlowDisk(t *testing.T) {
	h, dir := &Hub{}, t.TempDir()
	hang := make(chan struct{})
	h.Files(&content.Store{Dir: func() (string, error) { <-hang; return os.MkdirTemp(dir, "live-*") }, Free: func(string) (uint64, error) { return 1 << 40, nil }}, 32<<10)
	h.SetContent(true)
	h.After(0)
	h.KeepUpTo(-1)
	began := time.Now()
	x, answer := begin(h, io.LimitReader(zeros{}, 20<<20))
	answer()
	_, answer = begin(h, io.LimitReader(zeros{}, 20<<20))
	answer()
	if d := time.Since(began); d > 3*time.Second {
		t.Fatal(d)
	}
	began = time.Now()
	h.Clear()
	fetchable := Begin(Options{Hub: h, Host: "b.example"})
	if d := time.Since(began); d > time.Second || fetchable == nil {
		t.Fatal(d)
	}
	close(hang)
	h.Flush(10 * time.Second)
	if all, _ := filepath.Glob(filepath.Join(dir, "*", "*")); len(all) != 0 {
		t.Fatal(all)
	}
	if _, ok := h.Body(x.ev.ID, false); ok {
		t.Fatal("cleared")
	}
}

// A body that was broken off is not said to be whole.
func TestBrokenOff(t *testing.T) {
	free := uint64(1 << 40)
	h, _ := stored(t, &free)
	replace := compile([]content.Rule{{Direction: "download", Where: "body", Pattern: "no such", Action: "replace"}})
	long := strings.Repeat("0123456789", 90_000)
	for _, most := range []int64{0, -1} {
		h.KeepUpTo(most)
		for _, rules := range [][]*content.Rule{nil, replace} {
			for _, body := range []string{long, "short text"} {
				e := fetch(h, rules, "text/plain", body, int64(len(body))/2)
				if cut := e.RespCut; !cut || most != 0 && !e.RespWhole.Cut {
					t.Errorf("%d %v %d: %v %+v", most, rules != nil, len(body), cut, e.RespWhole)
				}
				e = fetch(h, rules, "text/plain", body, int64(len(body))+1)
				if len(body) < 100 && e.RespCut || most != 0 && (e.RespWhole.Cut || e.RespWhole.Size != int64(len(body))) {
					t.Errorf("all, %d %v %d: %v %+v", most, rules != nil, len(body), e.RespCut, e.RespWhole)
				}
			}
		}
	}
}

// Nor for long in all when it is only slow.
func TestSlowerDisk(t *testing.T) {
	h, dir := &Hub{}, t.TempDir()
	h.Files(&content.Store{Dir: func() (string, error) { return os.MkdirTemp(dir, "live-*") }, Free: func(string) (uint64, error) { time.Sleep(300 * time.Millisecond); return 1 << 40, nil }}, 32<<10)
	h.SetContent(true)
	h.After(0)
	h.KeepUpTo(-1)
	began := time.Now()
	x, answer := begin(h, io.LimitReader(zeros{}, 400<<20))
	answer()
	if d := time.Since(began); d > 5*time.Second {
		t.Fatal(d)
	}
	h.Flush(20 * time.Second)
	if e, _ := h.Event(x.ev.ID); e.RespWhole == nil || !e.RespWhole.Cut {
		t.Fatalf("%+v", e.RespWhole)
	}
}
