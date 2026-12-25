package daemon

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/inspect"
)

func TestTryCalls(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	want := func(path, body string, code int, parts ...string) {
		t.Helper()
		got, b := call("POST", "/v1/mitm"+path, body)
		for _, p := range parts {
			if !strings.Contains(b, p) {
				t.Errorf("%s: no %s", body, p)
			}
		}
		if got != code || t.Failed() {
			t.Fatalf("%s %s: %d %s", path, body, got, b)
		}
	}
	event := func() string {
		x := inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, App: config.App{Path: "/bin/app"}, Host: "site.test"})
		req, _ := http.NewRequest("POST", "https://site.test/api/a%20b?x=1", strings.NewReader("one"))
		req.Header = http.Header{"Content-Type": {"text/plain"}}
		x.Request(req, "site.test")
		_, _ = io.Copy(io.Discard, req.Body)
		resp := &http.Response{StatusCode: 201, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"name":"Ann"}`)), ContentLength: 14}
		x.Response(resp, "site.test")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		live := d.mitm.Hub.After(0).Events
		return fmt.Sprint(live[len(live)-1].ID)
	}
	d.mitm.Hub.After(0) // a viewer
	bare := event()
	want("/rule", `{"id":`+bare+`,"make":{"do":"block"}}`, 400, "were not kept")
	d.mitm.Hub.SetContent(true)
	id := event()
	want("/rule", `{"id":99,"make":{"do":"block"}}`, 404)
	want("/rule", `{"id":`+id+`,"make":{"do":"block","method":"POST"}}`, 200, `"line":"drop[method=POST]:site.test/api/a*"`, `"wider":true`)
	want("/rule", `{"id":`+id+`,"make":{"do":"change","whole":true,"what":"field","in":"download","find":"name"}}`, 200, `"error":"write what to put there`)
	want("/rule", `{"id":`+id+`,"make":{"do":"fake","whole":true}}`, 200, `"site":"site.test"`, `"status":201`, `"type":"application/json"`, `"body":"{\"name\":\"Ann\"}"`)

	want("/try", `{"id":99,"lines":["site.test"]}`, 404)
	want("/try", `{"id":`+id+`,"lines":["replace:site.test;field:name;to:Bob","drop[app=/bin/other]:site.test","record[app=/bin/app]:site.test"],"content":[{"direction":"download","where":"body","pattern":"Ann","action":"record"},{"direction":"download","where":"body","pattern":"Ann","apps":["/bin/other"]}]}`,
		200, `"lines":[{"state":"matched","count":1},{"state":"other_app"},{"state":"matched","count":1}]`, `"content":[{"state":"matched","count":1},{"state":"other"}]`, `"opened":true`, `"changed":true`, "Bob")
	if live := d.mitm.Hub.After(0); len(live.Events) != 2 || live.Recorded+live.Replaced != 0 {
		t.Errorf("%+v", live)
	}
}
