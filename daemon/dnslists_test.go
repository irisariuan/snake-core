package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestPresetDNSLists(t *testing.T) {
	_, call := controlDaemon(t, config.Default())
	code, body := call("GET", "/v1/dns/lists", "")
	var l config.DNSLists
	if err := json.Unmarshal([]byte(body), &l); err != nil || code != 200 || len(l.DoHDomains) == 0 || len(l.DoHAddresses) == 0 || len(l.CanaryDomains) == 0 {
		t.Fatalf("%d %.200s %v", code, body, err)
	}
	w := httptest.NewRecorder()
	controlled(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, httptest.NewRequest("GET", "/v1/dns/lists", nil))
	if w.Code != 204 {
		t.Errorf("a managing device gets %d", w.Code)
	}

	// Typed: brought into one form, without a list that is the built-in one.
	preset, _ := json.Marshal(l.DoHDomains)
	code, body = call("POST", "/v1/dns/lists", `{"doh_domains":`+string(preset)+`,"doh_addresses":[" 1.2.3.4/8 ","","1.0.0.0/8"],"canary_domains":[]}`)
	if code != 200 || strings.TrimSpace(body) != `{"doh_addresses":["1.0.0.0/8"],"canary_domains":[]}` {
		t.Errorf("%d %s", code, body)
	}
	if code, body = call("POST", "/v1/dns/lists", `{"doh_addresses":["1.2.3"]}`); code != 400 || !strings.Contains(body, "not an address or range") {
		t.Errorf("%d %s", code, body)
	}
}
