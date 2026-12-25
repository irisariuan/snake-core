package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

func TestAgainCalls(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	want := func(method, path, body string, code int, part string) string {
		t.Helper()
		got, b := call(method, path, body)
		if got != code || !strings.Contains(b, part) {
			t.Fatalf("%s %s: %d %s", method, path, got, b)
		}
		return b
	}
	want("PUT", "/v1/mitm/hold", `{"sites":["site.test"]}`, 400, "Live Traffic")
	want("GET", "/v1/mitm/har", "", 404, "no longer kept")
	want("PUT", "/v1/mitm/live", `{"content":true}`, 200, "")
	want("PUT", "/v1/mitm/hold", `{"sites":["drop:site.test"]}`, 400, "only names")
	want("PUT", "/v1/mitm/hold", `{"sites":["site.test"]}`, 200, `"hold":["site.test"]`)

	h := &d.mitm.Hub
	x := inspect.Begin(inspect.Options{Hub: h, App: config.App{Path: "/bin/app"}, Host: "site.test"})
	req, _ := http.NewRequest("POST", "https://site.test/a?token=1", strings.NewReader("one"))
	req.Header = http.Header{"Content-Type": {"text/plain"}, "Cookie": {"a=b"}}
	x.Request(req, "site.test")
	stopped := make(chan bool)
	go func() {
		stop, _, _ := x.Hold(req, "site.test")
		x.Finish(nil)
		stopped <- stop
	}()
	var id string
	for end := time.Now().Add(5 * time.Second); id == ""; time.Sleep(time.Millisecond) {
		if l := h.After(0); len(l.Events) == 1 && l.Events[0].Held == inspect.HeldWaiting {
			id = fmt.Sprint(l.Events[0].ID)
		} else if time.Now().After(end) {
			t.Fatalf("%+v", l)
		}
	}
	b := want("GET", "/v1/mitm/live/"+id+"/request", "", 200, `"body":"one"`)
	if strings.Contains(b, "/bin/app") {
		t.Fatal(b)
	}
	want("POST", "/v1/mitm/live/"+id+"/go", `{"draft":{"method":"GET","url":"https://other.test/"}}`, 400, "only go to the site")
	want("POST", "/v1/mitm/live/"+id+"/go", `{"stop":true}`, 200, "")
	if !<-stopped {
		t.Fatal("sent")
	}
	want("POST", "/v1/mitm/live/"+id+"/go", `{}`, 400, "no longer waiting")
	want("GET", "/v1/mitm/live/"+id+"/curl", "", 200, `-H 'cookie: a=b'`)
	want("GET", "/v1/mitm/live/99/curl", "", 404, "")
	b = want("GET", "/v1/mitm/har?id="+id, "", 200, `"version":"1.2"`)
	if strings.Contains(b, "a=b") || strings.Contains(b, "token=1") || !json.Valid([]byte(b)) {
		t.Fatal(b)
	}
	want("GET", "/v1/mitm/har?logins=1", "", 200, "a=b")
	want("GET", "/v1/mitm/har?id=x", "", 400, "")

	// Interception is off, and what a draft is from has to be known.
	want("POST", "/v1/mitm/send", `{"method":"GET","url":"https://site.test/","from":`+id+`}`, 400, "interception is off")
	cfg := config.Default()
	cfg.MITM.On = true
	d.setMITM(cfg)
	want("POST", "/v1/mitm/send", `{"method":"GET","url":"https://site.test/","from":99}`, 400, "open it again")
	want("POST", "/v1/mitm/send", `{"method":"GET","url":"http://site.test/","from":`+id+`}`, 400, "https://")

	o, err := NewOffline(d.path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	if o.mitmWay() != nil {
		t.Fatal("a way while nothing is routed")
	}
}

// An answer waits, and the app gets it as the person edited it.
func TestAnswerCalls(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	want := func(method, path, body string, code int, part string) {
		t.Helper()
		if got, b := call(method, path, body); got != code || !strings.Contains(b, part) {
			t.Fatalf("%s %s: %d %s", method, path, got, b)
		}
	}
	want("PUT", "/v1/mitm/live", `{"content":true}`, 200, "")
	want("PUT", "/v1/mitm/hold", `{"sites":["site.test"],"what":"x"}`, 400, "can be paused")
	want("PUT", "/v1/mitm/hold", `{"sites":["site.test"],"what":"answers"}`, 200, `"hold_what":"answers"`)
	h := &d.mitm.Hub
	x := inspect.Begin(inspect.Options{Hub: h, Host: "site.test"})
	req, _ := http.NewRequest("GET", "https://site.test/a", nil)
	x.Request(req, "site.test")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: 2, Body: io.NopCloser(strings.NewReader("{}"))}
	done := make(chan bool)
	go func() { done <- x.Response(resp, "site.test") }()
	id := ""
	for end := time.Now().Add(5 * time.Second); id == ""; time.Sleep(time.Millisecond) {
		if l := h.After(0); len(l.Events) == 1 && l.Events[0].HeldAnswer == inspect.HeldWaiting {
			id = fmt.Sprint(l.Events[0].ID)
		} else if time.Now().After(end) {
			t.Fatalf("%+v", l)
		}
	}
	want("GET", "/v1/mitm/live/"+id+"/answer", "", 200, `{"status":200,"headers":["content-type: application/json"],"body":"{}"}`)
	want("POST", "/v1/mitm/live/"+id+"/go", `{}`, 400, "no longer waiting")
	want("POST", "/v1/mitm/live/"+id+"/answer", `{"answer":{"status":99}}`, 400, "from 200 to 599")
	want("POST", "/v1/mitm/live/"+id+"/answer", `{"answer":{"status":404,"headers":[],"body":"no"}}`, 200, `"held_answer"`)
	if <-done || resp.StatusCode != 404 {
		t.Fatalf("%+v", resp)
	}
	want("GET", "/v1/mitm/live/"+id+"/answer", "", 400, "no longer waiting")
}
