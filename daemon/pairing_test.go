package daemon

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Phones build a new handler for every call (mobile.Core.Call): the
// answer must still find the pairing the join started.
func TestPairAnswerReachesJoinAcrossHandlers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	off, err := NewOffline(path)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	said := make(chan pair.Message, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		ps, err := pair.Accept(conn)
		if err != nil {
			return
		}
		m, _ := ps.Recv()
		said <- m
	}()
	call := func(method, path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		off.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(b)))
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, j := call("POST", "/v1/snakey/pair/join", map[string]string{"where": ln.Addr().String(), "name": "phone"})
	if code != http.StatusOK || len(j["icons"].([]any)) != pair.IconCount {
		t.Fatal(code, j)
	}
	code, a := call("POST", "/v1/snakey/pair/join/"+j["id"].(string)+"/answer", map[string]bool{"match": false})
	if code != http.StatusOK || a["error"] == nil {
		t.Fatal("answer:", code, a)
	}
	if m := <-said; m.Type != pair.NoMatch {
		t.Fatalf("server got %+v", m)
	}
	// Used up: a second answer finds nothing.
	if code, _ := call("POST", "/v1/snakey/pair/join/"+j["id"].(string)+"/answer", map[string]bool{"match": false}); code != http.StatusNotFound {
		t.Fatal("second answer:", code)
	}
}
