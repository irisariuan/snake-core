package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/rules"
)

// The rule editors' check works without a running daemon (Offline, as
// on a phone with the VPN off) and answers parts, problems and
// suggestions.
func TestRulesCheck(t *testing.T) {
	off, err := NewOffline(filepath.Join(t.TempDir(), "client.json"), NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(off.Handler())
	defer api.Close()
	body, _ := json.Marshal(map[string]any{"text": "app:fo\nexa mple.com", "mode": "", "cursor": 6})
	resp, err := http.Post(api.URL+"/v1/rules/check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r rules.Result
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || len(r.Lines) != 2 || r.Lines[1].Error == "" || r.Errors != 1 {
		t.Fatalf("%d %+v", resp.StatusCode, r)
	}
	if r.Completion == nil || r.Completion.Start != 4 || r.Completion.Items[0].Text != "folder:" {
		t.Fatalf("completion: %+v", r.Completion)
	}
}
