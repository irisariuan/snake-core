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

func TestLists(t *testing.T) {
	off, err := NewOffline(filepath.Join(t.TempDir(), "client.json"), NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(off.Handler())
	defer api.Close()
	call := func(path string, body, answer any) int {
		b, _ := json.Marshal(body)
		resp, err := http.Post(api.URL+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(answer); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	var got rules.Imported
	if code := call("/v1/lists/read", map[string]string{"text": "@name Ads\n||ads.example.com^\n"}, &got); code != 200 || got.List.Name != "Ads" {
		t.Fatalf("%d %+v", code, got)
	}
	var text struct{ Text string }
	if code := call("/v1/lists/text", got.List, &text); code != 200 || text.Text != "# snake rules v1\n@name Ads\n\nads.example.com\n" {
		t.Fatalf("%d %q", code, text.Text)
	}
	var no struct{ Error string }
	if code := call("/v1/lists/read", map[string]string{"text": "<html>"}, &no); code != 400 || no.Error == "" {
		t.Fatalf("%d %+v", code, no)
	}
}
