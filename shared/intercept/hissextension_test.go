package intercept

import (
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	extensions "github.com/irisariuan/snake-core/shared/extension/ask"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// The rules of a MITM tab go by the functions of an extension, and what one starts while
// it looks at a request is told with the app and the site.
func TestHissExtension(t *testing.T) {
	const code = `// @function risky(path: text): boolean
// @trigger seen(what: text)
function risky(c, path) { return path.includes("bad") && c.names[0] === "example.com" }
function request(r) { start("seen", r.method) }`
	h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer h.Close()
	h.Set([]extension.Source{{Name: "Kids", Code: code, Allowed: true, Open: []string{"trigger seen"}}})
	r, c := rulesRig(t, []string{"h2"}, everywhere{}, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "site") })
	var mu sync.Mutex
	var started []string
	r.Extensions = h
	r.Call = func(app config.App, site string, q *hiss.Call) ruleset.Told {
		if app.ID != browser.ID || app.Path != browser.Path {
			t.Error("asked about another app:", app)
		}
		return extensions.Function(h.Call).Told(q, extension.Connection{Names: []string{site}})
	}
	r.Started = func(_ config.App, site, name string, all []extension.Start) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range all {
			started = append(started, site+" "+name+" "+s.Trigger+" "+s.Text)
		}
	}
	use := func(rules string, have ...config.Extension) {
		t.Helper()
		if err := r.Configure(config.MITM{On: true}, map[int]config.Intercept{0: {Hiss: []string{"@rules 2.1\n@place mitm\nuse risky from extension \"Kids\"\n" + rules}, Extensions: have}}); err != nil {
			t.Fatal(err)
		}
		c.CloseIdleConnections()
	}
	get := func(path string) string {
		t.Helper()
		res, err := c.Get("https://example.com" + path)
		if err != nil {
			return "closed"
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode == http.StatusForbidden {
			return "blocked"
		}
		return string(b)
	}
	kids := config.Extension{Name: "Kids", Code: code}
	use("example.com and risky(\"bad\") -> drop\nexample.com -> run(\"Kids\")", kids)
	if got := get("/"); got != "blocked" {
		t.Error("risky:", got)
	}
	use("example.com and risky(\"good\") -> drop\nexample.com -> run(\"Kids\")", kids)
	if got := get("/"); got != "site" {
		t.Error("not risky:", got)
	}
	mu.Lock()
	if !slices.Contains(started, "example.com Kids seen GET") {
		t.Error("started:", started)
	}
	mu.Unlock()
	// Without the extension there is no answer.
	use("example.com and risky(\"bad\") -> drop\nexample.com -> inspect")
	if got := get("/"); got != "site" {
		t.Error("without it:", got)
	}
	use("example.com and risky(\"bad\", on_fail: drop) -> inspect")
	if got := get("/"); got != "blocked" {
		t.Error("without it, with on_fail: drop:", got)
	}
}
