package intercept

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/intercept/inspect"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Which connections a MITM tab in Hiss opens.
func TestHissOpens(t *testing.T) {
	rules, errs := hiss.Compile("@rules 2\na.example\nb.example -> drop\n", hiss.Connections)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	home := hiss.Yes(true)
	m := &Proxy{Path: filepath.Join(t.TempDir(), "ca.pem"), Sessions: ruleset.NewSessions()}
	m.Network = func(name string) (hiss.Value, bool) { return home, name == "Home" }
	if err := m.Configure(config.MITM{On: true}, map[int]config.Intercept{
		1: {Hiss: []string{"@rules 2\n*\n!no.a.example"}, Rules: rules},
		2: {Hiss: []string{"@rules 2\n!no.example"}, Auto: true},
		3: {Hiss: []string{"@rules 2\na.example\nb.example -> dorp"}}, // is never saved
		4: {Hiss: []string{"@rules 2\ndevice(\"tv\") and tv.example\nnetwork(\"Home\") and home.example\n!away.example\nnetwork(\"Away\") and (away.example|out.example)"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		policy int
		app    config.App
		name   string
		want   bool
	}{
		{1, browser, "www.a.example", true},
		{1, browser, "no.a.example", false},
		{1, browser, "b.example", false}, // only blocked
		{4, browser, "tv.example", false},
		{4, config.App{Device: "tv"}, "tv.example", true},
		{4, browser, "home.example", true},
		{4, browser, "away.example", false},
		{4, browser, "out.example", true}, // it is not known, and to open is no way out
		{0, browser, "a.example", false},
		{2, browser, "a.example", false},
		{config.Led(2), browser, "a.example", true},
		{config.Led(2), browser, "no.example", false},
		{config.Led(2), browser, "", false},
		{3, browser, "a.example", false},
	} {
		if got := m.Wants(x.app, x.policy, x.name); got != x.want {
			t.Errorf("policy %d, %s: %v", x.policy, x.name, got)
		}
	}
	if home = hiss.Yes(false); m.Wants(browser, 4, "home.example") {
		t.Error("opened away from home")
	}
}

// Rules in Hiss on real connections: a variable goes on from one request to the
// next, and a condition goes by the request as the app sent it.
func TestHissRules(t *testing.T) {
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = io.WriteString(w, r.Method+" "+r.Header.Get("X-New")+" "+string(b)+" ad")
	})
	for _, proto := range []string{"h2", "http/1.1"} {
		hub := &inspect.Hub{}
		hub.After(0)
		c := relayFixture(t, proto, []config.ContentRule{{Action: config.ContentReplace, Direction: config.ContentDownload, Where: config.ContentBody, Pattern: "ad", Replace: "add"}}, hub, site,
			"@rules 2",
			"var over = false",
			"site.test/page and method == POST",
			"  -> set_header(\"X-New\", \"yes\"), append(\"&more=1\", in: request_body)",
			"site.test/last -> set($over, true)",
			"site.test and ($over or status == 404) -> drop",
			"site.test and request_url contains \"secret\" -> drop",
		)
		do := func(method, path, text string) string {
			t.Helper()
			req, _ := http.NewRequest(method, "https://site.test"+path, strings.NewReader(text))
			req.Header.Set("Content-Type", "text/plain")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", proto, path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("%s %s: %v", proto, path, err)
			}
			if resp.StatusCode == http.StatusForbidden {
				// The connection to the site may have ended with it, and this one
				// after it: a POST just then would fail.
				c.CloseIdleConnections()
				return "blocked"
			}
			return string(b)
		}
		for _, x := range [][3]string{
			{"POST", "/page", "POST yes a=1&more=1 add"},
			{"PUT", "/page", "PUT  a=1 add"},
			{"POST", "/missing", "blocked"},
			{"POST", "/x?q=secret", "blocked"},
			{"POST", "/x", "POST  a=1 add"},
			{"POST", "/last", "POST  a=1 add"},
			{"POST", "/x", "blocked"},
		} {
			if got := do(x[0], x[1], "a=1"); got != x[2] {
				t.Errorf("%s %s %s: %q", proto, x[0], x[1], got)
			}
		}
	}
}
