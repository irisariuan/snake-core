package daemon

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
)

// POST /v1/pause and /v1/resume, and what the status says.
func TestPauseAPI(t *testing.T) {
	sys := fakeSys{}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	h := d.Handler()
	do := func(path, body string) Status {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(body)))
		var st Status
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil {
			t.Fatalf("%s %s: %d %s", path, body, w.Code, w.Body)
		}
		return st
	}
	if st := d.Status(); st.Paused != nil {
		t.Fatal("paused from the start")
	}
	st := do("/v1/pause", `{"minutes":5}`)
	if st.Paused == nil || st.Paused.Until == nil || time.Until(*st.Paused.Until) < 4*time.Minute {
		t.Fatalf("5 minutes: %+v", st.Paused)
	}
	if st := do("/v1/pause", ""); st.Paused == nil || st.Paused.Until != nil {
		t.Fatalf("until resumed: %+v", st.Paused)
	}
	if st := do("/v1/resume", ""); st.Paused != nil {
		t.Fatalf("resumed: %+v", st.Paused)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/pause", strings.NewReader(`{"minutes":-1}`)))
	if w.Code != 400 {
		t.Fatalf("negative minutes: %d", w.Code)
	}
}
