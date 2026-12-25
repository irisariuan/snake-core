package inspect

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/content"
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
	if d, err := e.Draft(); err != nil || d.BodyState != BodyMissing {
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
