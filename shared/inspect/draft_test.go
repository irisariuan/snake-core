package inspect

import (
	"net/http"
	"strings"
	"testing"
)

// What an app sent with TLS is not sent again without, and the other way round
// the person may say so.
func TestDraftKeepsTLS(t *testing.T) {
	for _, plain := range []bool{false, true} {
		h := &Hub{}
		h.SetContent(true)
		h.After(0)
		x := Begin(Options{Hub: h, Host: "a.test", Plain: plain})
		req, _ := http.NewRequest("GET", "/x", nil)
		x.Request(req, "a.test")
		x.Finish(nil)
		d, err := h.Draft(x.ev.ID)
		if err != nil || strings.HasPrefix(d.URL, "http://a.test/x") != plain {
			t.Fatal(d.URL, err)
		}
		d.URL = "http://a.test/x"
		if _, err := h.Origin(d); (err == nil) != plain {
			t.Errorf("plain %v: %v", plain, err)
		}
		d.URL = "https://a.test/x"
		if _, err := h.Origin(d); err != nil {
			t.Error(err)
		}
	}
}
