package mobile

import (
	"net/http"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/platform"
)

func failing(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	s := r.URL.Query().Get("name")
	_ = s[len(s)+1:]
}

// A request that panics fails alone, and the log does not say what it was
// about.
func TestCallPanics(t *testing.T) {
	c := &Core{log: daemon.NewLog(nil)}
	r := c.serve(http.HandlerFunc(failing), "POST", "/v1/x?name=secret.example", []byte("secret"))
	if r.Status != http.StatusInternalServerError || !strings.Contains(string(r.Body), `"error"`) {
		t.Errorf("%d %s", r.Status, r.Body)
	}
	l := c.log.After(0)
	if len(l) != 1 || !strings.Contains(l[0].Text, "failing:") || strings.Contains(l[0].Text, "secret") {
		t.Errorf("%+v", l)
	}
	if r := c.serve(http.NotFoundHandler(), "GET", "not a path", nil); r.Status != http.StatusInternalServerError {
		t.Errorf("a path that is none: %d", r.Status)
	}
	if r := c.serve(http.NotFoundHandler(), "GET", "/v1/x", nil); r.Status != http.StatusNotFound {
		t.Errorf("the next request: %d", r.Status)
	}
}

// The sync answers whether the core routes or not.
func TestCallSync(t *testing.T) {
	c, err := Open(t.TempDir(), quietHost{t})
	if err != nil {
		t.Fatal(err)
	}
	want := http.StatusOK
	if !daemon.SyncsDevices() {
		want = http.StatusNotFound
	}
	ask := func() {
		t.Helper()
		if r := c.Call("GET", "/v1/sync", nil); r.Status != want {
			t.Errorf("%d %s", r.Status, r.Body)
		}
	}
	ask()
	if err := c.start(&startSys{dev: platform.NewChanDevice("test0", platform.MTU, 16, func([]byte) {})}, nil); err != nil {
		t.Fatal(err)
	}
	ask()
	c.NetworkChanged()
	c.Stop()
	c.NetworkChanged()
	ask()
}
