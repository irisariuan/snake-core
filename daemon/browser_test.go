package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func browserConfig() *config.Config {
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "wg", Name: "Home WG", Type: config.TypeWireGuard}}
	cfg.RuleLists = []config.RuleList{{Name: "L", Domains: []string{"listed.example", "!not.example"}}}
	on := func(p config.Policy) config.Policy {
		p.Name, p.Enabled, p.Tunnels = "P"+string(rune('0'+p.ID)), true, []string{"wg"}
		return p
	}
	cfg.Policies = []config.Policy{
		on(config.Policy{ID: 1, Domains: []string{"example.org"}}),
		on(config.Policy{ID: 2, Apps: []string{"/Applications/B.app"}}),
		on(config.Policy{ID: 3, Domains: []string{"!example.org", "drop:ads.example"}}),
		{ID: 4, Name: "P4", Tunnels: []string{"wg"}, Domains: []string{"example.net"}},
		on(config.Policy{ID: 5, Lists: []string{"L"}}),
		on(config.Policy{ID: 6, Domains: []string{"taken.example"}, CIDRs: []string{"198.51.100.0/24"}}),
	}
	return cfg
}

func TestBrowser(t *testing.T) {
	d, call := controlDaemon(t, browserConfig())
	ask := func(q string) BrowserView {
		t.Helper()
		code, b := call("POST", "/v1/browser", q)
		var v BrowserView
		if code != http.StatusOK || json.Unmarshal([]byte(b), &v) != nil {
			t.Fatalf("%s: %d %s", q, code, b)
		}
		return v
	}
	adds := func(v BrowserView) (out []int) {
		for _, p := range v.Site.Add {
			out = append(out, p.ID)
		}
		return out
	}

	v := ask(`{"do":"site","site":"www.new.example"}`)
	if !v.Pages || v.Site.State != WayDirect || v.Site.Policy != "" || !slices.Equal(adds(v), []int{1, 5, 6}) {
		t.Errorf("a new site: %+v", v.Site)
	}
	// Only policies before the one that takes it are asked; a list's
	// exception wins; the browser itself can be what a policy takes.
	for q, want := range map[string][]int{
		`{"do":"site","site":"a.taken.example"}`:                                          {1, 5},
		`{"do":"site","site":"not.example"}`:                                              {1, 6},
		`{"do":"site","site":"example.org"}`:                                              nil,
		`{"do":"site","site":"new.example","app":"/Applications/B.app/Contents/MacOS/B"}`: {1},
		`{"do":"site","site":"198.51.100.7"}`:                                             {1, 5},
		`{"do":"site","site":"[2001:db8::1]"}`:                                            {1, 5, 6},
		`{"do":"site","site":"printer"}`:                                                  nil,
	} {
		if got := adds(ask(q)); !slices.Equal(got, want) {
			t.Errorf("%s: add to %v, want %v", q, got, want)
		}
	}
	if v := ask(`{"do":"site","site":"x.ads.example"}`); v.Site.State != WayBlock || v.Site.Policy != "P3" {
		t.Errorf("a blocked site: %+v", v.Site)
	}
	if v := ask(`{"do":"site"}`); v.Site != nil {
		t.Errorf("a page without a site: %+v", v.Site)
	}

	// Add with other servers of the page, and take it back.
	before, _ := json.Marshal(d.Config().Policies)
	v = ask(`{"do":"add","policy":6,"site":"www.new.example","more":["cdn.example","x.new.example","ads.example","listed.example","bad name","203.0.113.9"]}`)
	if v.Added == nil || !slices.Equal(v.Added.Sites, []string{"new.example", "cdn.example", "203.0.113.9"}) ||
		!slices.Equal(v.Added.Left, []string{"ads.example", "listed.example"}) || v.Site.Policy != "P6" {
		t.Errorf("added: %+v %+v", v.Added, v.Site)
	}
	p := d.Config().Policies[5]
	if !slices.Equal(p.Domains, []string{"taken.example", "new.example", "cdn.example"}) || !slices.Equal(p.CIDRs, []string{"198.51.100.0/24", "203.0.113.9/32"}) {
		t.Errorf("policy: %v %v", p.Domains, p.CIDRs)
	}
	if v = ask(`{"do":"undo","site":"new.example","undo":"` + v.Added.Undo + `"}`); v.Site.Policy != "" {
		t.Errorf("after undo: %+v", v.Site)
	}
	if after, _ := json.Marshal(d.Config().Policies); string(after) != string(before) {
		t.Errorf("undo left %s, was %s", after, before)
	}

	for q, want := range map[string]int{
		`{"do":"add","policy":6,"site":"example.org"}`: http.StatusConflict,
		`{"do":"add","policy":2,"site":"new.example"}`: http.StatusConflict,
		`{"do":"add","policy":6}`:                      http.StatusBadRequest,
		`{"do":"undo","undo":"x"}`:                     http.StatusConflict,
		`{"do":"site","site":"a b"}`:                   http.StatusBadRequest,
		`{"do":"site","site":"!example.com"}`:          http.StatusBadRequest,
		`{"do":"site","site":"drop:example.com"}`:      http.StatusBadRequest,
		`{"do":"config"}`:                              http.StatusBadRequest,
		`{"do":"pause","minutes":-1}`:                  http.StatusBadRequest,
	} {
		if code, b := call("POST", "/v1/browser", q); code != want {
			t.Errorf("%s: %d %s, want %d", q, code, b, want)
		}
	}

	if v := ask(`{"do":"pause","minutes":5,"site":"example.org"}`); v.Paused == nil || v.Site == nil {
		t.Errorf("paused: %+v", v)
	}
	if v := ask(`{"do":"resume"}`); v.Paused != nil {
		t.Errorf("resumed: %+v", v)
	}
}

// Nothing that the extension gets names a key or a server.
func TestBrowserSaysLittle(t *testing.T) {
	cfg := browserConfig()
	cfg.Tunnels[0].Conf = "[Interface]\nPrivateKey = SECRET"
	_, call := controlDaemon(t, cfg)
	for _, q := range []string{`{"do":"site","site":"example.org"}`, `{"do":"add","policy":6,"site":"new.example"}`} {
		if _, b := call("POST", "/v1/browser", q); strings.Contains(b, "SECRET") || strings.Contains(b, "conf") {
			t.Errorf("%s: %s", q, b)
		}
	}
}

// A later policy for everything takes the page's servers until they are added.
func TestBrowserAddBeforeAllTraffic(t *testing.T) {
	cfg := browserConfig()
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 7, Name: "All", Enabled: true, Tunnels: []string{"wg"}, AllTraffic: true})
	cfg.Policies[5].Domains = append(cfg.Policies[5].Domains, "drop:b.taken.example")
	_, call := controlDaemon(t, cfg)
	code, b := call("POST", "/v1/browser", `{"do":"add","policy":6,"site":"www.gov.uk","more":["cdn.example","ads.example","a.taken.example","b.taken.example"]}`)
	var v BrowserView
	if err := json.Unmarshal([]byte(b), &v); code != http.StatusOK || err != nil {
		t.Fatalf("%d %s", code, b)
	}
	// gov.uk is what others have their sites under.
	if !slices.Equal(v.Added.Sites, []string{"www.gov.uk", "cdn.example"}) || !slices.Equal(v.Added.Left, []string{"ads.example", "b.taken.example"}) {
		t.Errorf("added: %+v", v.Added)
	}
}

// Not for a device that manages this one.
func TestBrowserNotForControllers(t *testing.T) {
	d, _ := controlDaemon(t, config.Default())
	w := httptest.NewRecorder()
	controlled(d.Handler()).ServeHTTP(w, httptest.NewRequest("POST", "/v1/browser", strings.NewReader(`{"do":"site"}`)))
	if w.Code != http.StatusForbidden {
		t.Errorf("a controller got %d", w.Code)
	}
}
