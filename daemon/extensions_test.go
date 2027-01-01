package daemon

import (
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	"github.com/irisariuan/snake-core/shared/inspect"
)

func callAPI(t *testing.T, h http.Handler, method, path string, body any, want int, to any) string {
	t.Helper()
	b, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(string(b))))
	if w.Code != want {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	if to != nil {
		if err := json.Unmarshal(w.Body.Bytes(), to); err != nil {
			t.Fatal(err)
		}
	}
	return w.Body.String()
}

const (
	workOnly = `function connection(c) { return c.names[0] === "work.example" }`
	always   = `function connection(c) { return true }`
)

func extensionConfig(code string) *config.Config {
	c := config.Default()
	c.Policies = []config.Policy{{ID: 1, Name: "Work", Enabled: true, Action: config.ActionBlock, Domains: []string{"extension:My-Work"}}}
	c.Extensions = []config.Extension{{Name: "My-Work", Code: code}}
	return c
}

// An extension runs once the person allowed its code on this device, and not
// any more when the code is another.
func TestExtensionAllowed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := extensionConfig(workOnly).Save(path); err != nil {
		t.Fatal(err)
	}
	o, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	h := o.Handler()
	blocked := func(name string) bool {
		t.Helper()
		var v struct{ Action string }
		for range 20 { // a slow machine may take too long for the first
			callAPI(t, h, "POST", "/v1/test", map[string]string{"name": name}, 200, &v)
			if v.Action == "block" {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	name := "/v1/extensions/" + "My-Work"
	if blocked("work.example") {
		t.Error("it runs though nobody allowed it")
	}
	callAPI(t, h, "POST", name+"/allow", map[string]string{"code": always}, 409, nil)
	callAPI(t, h, "POST", name+"/allow", map[string]string{}, 400, nil)
	callAPI(t, h, "POST", "/v1/extensions/other/allow", map[string]string{"code": workOnly}, 404, nil)
	var all []keep.View
	callAPI(t, h, "POST", name+"/allow", map[string]string{"code": workOnly}, 200, &all)
	if len(all) != 1 || !all[0].Allowed || all[0].Before != nil {
		t.Errorf("%+v", all)
	}
	if !blocked("work.example") {
		t.Error("it does not run")
	}
	if st, err := os.Stat(filepath.Join(filepath.Dir(path), keep.AllowedFile)); err != nil || st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Error(st, err)
	}

	// Other code, by the settings (iCloud, a router, another computer).
	callAPI(t, h, "PUT", "/v1/config", extensionConfig(always), 200, nil)
	if blocked("work.example") {
		t.Error("code that nobody allowed runs")
	}
	callAPI(t, h, "GET", "/v1/extensions", nil, 200, &all)
	if all[0].Allowed || all[0].Before == nil || *all[0].Before != workOnly || all[0].Code != always {
		t.Errorf("%+v", all)
	}
	var seen keep.CodeView
	callAPI(t, h, "GET", name+"/lines", nil, 200, &seen)
	if seen.Code != always || len(seen.Lines) < 2 || seen.Lines[0].Kind != "-" {
		t.Errorf("%+v", seen)
	}
	callAPI(t, h, "GET", "/v1/extensions/other/lines", nil, 404, nil)
	// An older app that does not know extensions leaves them.
	var older map[string]any
	b, _ := json.Marshal(extensionConfig(""))
	json.Unmarshal(b, &older)
	delete(older, "extensions")
	callAPI(t, h, "PUT", "/v1/config", older, 200, nil)
	if x := o.Config().Extensions; len(x) != 1 || x[0].Code != always {
		t.Errorf("%+v", x)
	}
	older["extensions"] = []any{}
	callAPI(t, h, "PUT", "/v1/config", older, 200, nil)
	if x := o.Config().Extensions; len(x) != 0 {
		t.Errorf("%+v", x)
	}
	// Back to the code that was allowed.
	callAPI(t, h, "PUT", "/v1/config", extensionConfig(workOnly), 200, nil)
	if !blocked("work.example") {
		t.Error("the person allowed this code")
	}
	callAPI(t, h, "DELETE", name+"/allow", nil, 200, &all)
	if all[0].Allowed || blocked("work.example") {
		t.Error("it still runs")
	}
}

func TestExtensionTry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	o, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	h := o.Handler()
	try := func(call string, q any) (a keep.Trial) {
		for range 20 {
			a = keep.Trial{}
			callAPI(t, h, "POST", "/v1/extensions/"+call, q, 200, &a)
			if a.Error == nil || a.Error.Line > 0 {
				break
			}
		}
		return a
	}
	if a := try("check", map[string]string{"code": workOnly}); a.Info == nil || len(a.Info.Functions) != 1 {
		t.Errorf("%+v", a)
	}
	if a := try("check", map[string]string{"code": "\nfunction ("}); a.Error == nil || a.Error.Line != 2 || a.Info != nil {
		t.Errorf("%+v", a)
	}
	if a := try("try", map[string]any{"code": workOnly, "connection": map[string]any{"names": []string{"work.example"}}}); a.Verdict == nil || !a.Verdict.Yes {
		t.Errorf("%+v", a)
	}
	a := try("try", map[string]any{"code": `function request(r) { log("hi"); r.body += "!"; return r }`, "function": "request",
		"message": map[string]any{"url": "https://a.example/", "method": "POST", "headers": map[string]any{}}, "body": "hello"})
	if a.Change == nil || a.Change.Body == nil || *a.Change.Body != "hello!" || len(a.Log) != 1 {
		t.Errorf("%+v", a)
	}
	if len(a.Lines) != 4 || a.Lines[2].Kind != "-" || a.Lines[3].Text != "hello!" {
		t.Errorf("%+v", a.Lines)
	}
	if a := try("try", map[string]any{"code": `function request(r) { log(String(r.body)) }`, "function": "request",
		"message": map[string]any{"url": "https://a.example/", "method": "POST", "headers": map[string]any{}}, "body": strings.Repeat("x", 1<<20+1)}); a.Body != "long" || len(a.Lines) != 1 || len(a.Log) != 1 || a.Log[0] != "null" {
		t.Errorf("%s %d %v", a.Body, len(a.Lines), a.Log)
	}
	callAPI(t, h, "POST", "/v1/extensions/try", map[string]string{"code": workOnly}, 400, nil)
	// With a connection of the activity.
	at := time.Date(2026, 5, 1, 7, 30, 0, 0, time.Local)
	record := engine.Record{Time: at, Network: "udp", Name: "work.example", Dst: "192.0.2.1:8443", App: config.App{ID: "com.example.app"}}
	seen := `function connection(c) { return [c.names[0], c.address, c.port, c.protocol, c.app, c.hour, c.lookup].join(" ") }`
	if a := try("try", map[string]any{"code": seen, "record": record}); a.Verdict == nil || a.Verdict.Word != "work.example 192.0.2.1 8443 udp com.example.app 7 false" || len(a.Lines) == 0 {
		t.Errorf("%+v", a)
	}
	// Real use does not take a reverse name for a site's either.
	record.Name, record.ReverseName = "", "host.example"
	if a := try("try", map[string]any{"code": seen, "record": record}); a.Verdict == nil || a.Verdict.Word != " 192.0.2.1 8443 udp com.example.app 7 false" {
		t.Errorf("%+v", a)
	}
	record.Name = "work.example"
	record.Lookup, record.Dst = true, "8.8.8.8:53"
	if a := try("try", map[string]any{"code": seen, "record": record}); a.Verdict == nil || a.Verdict.Word != "work.example  443 tcp com.example.app 7 true" {
		t.Errorf("%+v", a)
	}
	callAPI(t, h, "POST", "/v1/extensions/try", map[string]any{"code": workOnly, "function": "request", "live": 7}, 400, nil)
	// More than the engine takes at all.
	long := strings.Repeat(" ", 5<<20)
	for call, q := range map[string]any{"check": map[string]any{"code": long}, "try": map[string]any{"code": long, "connection": map[string]any{}}} {
		if a := try(call, q); a.Error == nil || a.Error.Message != "the code is too long" {
			t.Errorf("%s: %+v", call, a.Error)
		}
	}
}

// Code can be tried with a request whose contents are kept.
func TestExtensionTryLive(t *testing.T) {
	d, _ := startedWith(t, extensionConfig(workOnly))
	h := d.Handler()
	callAPI(t, h, "PUT", "/v1/mitm/live", map[string]bool{"content": true}, 200, nil)
	x := inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, Host: "site.test"})
	req, _ := http.NewRequest("GET", "https://site.test/a?b=1", nil)
	x.Request(req, "site.test")
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"items":[1,2]}`)), ContentLength: 15}
	x.Response(resp, "site.test")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	id := d.mitm.Hub.After(0).Events[0].ID
	code := `function answer(a) { const o = JSON.parse(a.body); o.items.pop(); a.body = JSON.stringify(o); return a }
function request(r) { return reply({ status: 404, body: r.method + " " + r.url }) }`
	var a keep.Trial
	callAPI(t, h, "POST", "/v1/extensions/try", map[string]any{"code": code, "function": "answer", "live": id}, 200, &a)
	var kinds string
	for _, l := range a.Lines {
		kinds += cmp.Or(l.Kind, ".")
	}
	if a.Change == nil || a.Change.Body == nil || *a.Change.Body != `{"items":[1]}` || kinds != ".....--+.." || a.Body != "" || a.Edited {
		t.Errorf("%s %+v", kinds, a)
	}
	// Only the start of a long one is kept, here up to within a character.
	x = inspect.Begin(inspect.Options{Hub: &d.mitm.Hub, Host: "site.test"})
	x.Request(req, "site.test")
	resp = &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("漢", 200<<10))), ContentLength: 600 << 10}
	x.Response(resp, "site.test")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	events := d.mitm.Hub.After(0).Events
	a = keep.Trial{}
	callAPI(t, h, "POST", "/v1/extensions/try", map[string]any{"code": `function answer(a) { log(a.body[0]) }`, "function": "answer", "live": events[len(events)-1].ID}, 200, &a)
	if a.Body != inspect.BodyCut || len(a.Log) != 1 || a.Log[0] != "漢" {
		t.Errorf("%s %v %+v", a.Body, a.Log, a.Error)
	}
	a = keep.Trial{}
	callAPI(t, h, "POST", "/v1/extensions/try", map[string]any{"code": code, "function": "request", "live": id}, 200, &a)
	if a.Change == nil || !a.Change.Reply || a.Lines[0].Text != "404" || a.Lines[len(a.Lines)-1].Text != "GET https://site.test/a?b=1" {
		t.Errorf("%+v", a)
	}
}

// A computer that manages this one can change the code, but neither let it run
// nor see what was allowed or logged.
func TestExtensionController(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := extensionConfig(workOnly).Save(path); err != nil {
		t.Fatal(err)
	}
	o, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	h := controlled(o.Handler())
	var s struct{ Extensions []any }
	if callAPI(t, h, "GET", "/v1/status", nil, 200, &s); len(s.Extensions) > 0 {
		t.Errorf("the status tells what is allowed: %+v", s)
	}
	if callAPI(t, o.Handler(), "GET", "/v1/status", nil, 200, &s); len(s.Extensions) != 1 {
		t.Errorf("the status here: %+v", s)
	}
	for _, c := range [][2]string{{"GET", ""}, {"POST", "/My-Work/allow"}, {"DELETE", "/My-Work/allow"}, {"GET", "/My-Work/log"}, {"GET", "/My-Work/lines"},
		{"DELETE", "/My-Work/log"}, {"POST", "/check"}, {"POST", "/try"}, {"POST", "/test"}} {
		callAPI(t, h, c[0], "/v1/extensions"+c[1], map[string]string{"code": workOnly}, 403, nil)
	}
}

// With a file that cannot be read nothing runs, until the person decides anew.
func TestExtensionFileDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(filepath.Join(filepath.Dir(path), keep.AllowedFile), []byte("[{"), 0o600)
	x := newExtensions(path, t.Logf)
	defer x.Close()
	x.Set(extensionConfig(workOnly).Extensions)
	if s := x.Status(); s[0].Allowed {
		t.Errorf("%+v", s)
	}
	code := workOnly
	if err := x.Allow("my-work", &code); err != nil {
		t.Fatal(err)
	}
	if s := x.Status(); !s[0].Allowed {
		t.Errorf("%+v", s)
	}
}

func TestExtensionSettings(t *testing.T) {
	many := []config.Extension{}
	for range 65 {
		many = append(many, config.Extension{Name: "a"})
	}
	for name, all := range map[string][]config.Extension{
		"no name":     {{Code: "x"}},
		"two":         {{Name: "a"}, {Name: "A"}},
		"too long":    {{Name: "a", Code: strings.Repeat("x", extension.CodeLimit+1)}},
		"too many":    many,
		"lines":       {{Name: "a", Code: strings.Repeat("\n", 20000)}},
		"other lines": {{Name: "a", Code: strings.Repeat("\r", 20000)}},
		"not text":    {{Name: "a", Code: "\xff"}},
		"a bad one":   {{Name: "a:b"}},
	} {
		c := config.Default()
		c.Extensions = all
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The running helper asks a process of its own.
func TestExtensionRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := extensionConfig(workOnly).Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	code := workOnly
	if err := d.ext.Allow("My-Work", &code); err != nil {
		t.Fatal(err)
	}
	if s := d.Status().Extensions; len(s) != 1 || !s[0].Allowed {
		t.Errorf("%+v", s)
	}
	for range 20 {
		v, err := d.Test(config.App{}, "work.example", netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		if v.Action == config.ActionBlock {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the extension does not count")
}

// The person can allow what was just saved, though it is not applied yet, and
// nothing stays of an extension that is gone.
func TestExtensionSavedNotApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := extensionConfig(workOnly).Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first, second := workOnly, always
	if err := d.ext.Allow("My-Work", &first); err != nil {
		t.Fatal(err)
	}
	both := extensionConfig(always)
	both.Extensions = append(both.Extensions, config.Extension{Name: "other", Code: always})
	if _, err := d.saveConfig(both); err != nil { // alone: nothing applies it
		t.Fatal(err)
	}
	if v := d.ext.Views(); len(v) != 2 || v[0].Allowed || v[0].Code != always {
		t.Errorf("%+v", v)
	}
	for _, name := range []string{"My-Work", "other"} {
		if err := d.ext.Allow(name, &second); err != nil {
			t.Error(err)
		}
	}
	if _, err := d.saveConfig(extensionConfig(always)); err != nil {
		t.Fatal(err)
	}
	if err := d.ext.Allow("My-Work", &second); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(path), keep.AllowedFile)); err != nil || strings.Contains(string(b), "other") {
		t.Errorf("still allowed: %s %v", b, err)
	}
}

// The extensions can be looked at and allowed while nothing is routed.
func TestExtensionStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := extensionConfig(workOnly).Save(path); err != nil {
		t.Fatal(err)
	}
	h := (&Switch{path: path, logf: t.Logf, log: NewLog(t.Logf)}).Handler()
	var all []keep.View
	callAPI(t, h, "GET", "/v1/extensions", nil, 200, &all)
	if len(all) != 1 || all[0].Allowed {
		t.Errorf("%+v", all)
	}
	callAPI(t, h, "POST", "/v1/extensions/My-Work/allow", map[string]string{"code": workOnly}, 200, &all)
	if len(all) != 1 || !all[0].Allowed {
		t.Errorf("%+v", all)
	}
	var s struct{ Extensions []ExtensionStatus }
	callAPI(t, h, "GET", "/v1/status", nil, 200, &s)
	if len(s.Extensions) != 1 || !s.Extensions[0].Allowed {
		t.Errorf("%+v", s)
	}
}

func startedWith(t *testing.T, cfg *config.Config) (d *Daemon, dir string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, newWatchSys(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, filepath.Dir(path)
}

// A computer that manages this one does not learn by a test whether an
// extension runs, and tests do not pause one.
func TestExtensionTestOnly(t *testing.T) {
	d, _ := startedWith(t, extensionConfig(`function connection(c) { throw new Error("no") }`))
	h := controlled(d.Handler())
	q := map[string]string{"name": "work.example"}
	before := callAPI(t, h, "POST", "/v1/test", q, 200, nil)
	code := d.Config().Extensions[0].Code
	if err := d.ext.Allow("My-Work", &code); err != nil {
		t.Fatal(err)
	}
	if after := callAPI(t, h, "POST", "/v1/test", q, 200, nil); after != before {
		t.Errorf("%s, then %s", before, after)
	}
	for range 5 {
		callAPI(t, d.Handler(), "POST", "/v1/test", q, 200, nil)
	}
	if s := d.ext.Status(); s[0].Paused != nil {
		t.Error("tests paused it")
	}
}

// Until new settings are in force, the policies before them keep the
// extension that the new ones do not have.
func TestExtensionGoneNotApplied(t *testing.T) {
	d, _ := startedWith(t, extensionConfig(workOnly))
	code := workOnly
	if err := d.ext.Allow("My-Work", &code); err != nil {
		t.Fatal(err)
	}
	blocked := func() bool {
		for range 40 {
			if v, _ := d.Test(config.App{}, "work.example", netip.Addr{}); v.Action == config.ActionBlock {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	if !blocked() {
		t.Fatal("it does not run")
	}
	next := extensionConfig("")
	next.Extensions, next.Policies[0].Domains = nil, []string{"work.example"}
	if _, err := d.saveConfig(next); err != nil {
		t.Fatal(err)
	}
	if v, _ := d.Test(config.App{}, "work.example", netip.Addr{}); v.Action != config.ActionBlock {
		t.Errorf("%+v", v)
	}
	if len(d.ext.Views()) != 0 {
		t.Error("the app still sees it")
	}
}

// A request that takes its time does not hold up the start, and what it asks
// for afterwards is not lost.
func TestExtensionHandOver(t *testing.T) {
	d, dir := startedWith(t, extensionConfig(workOnly))
	s := &Switch{path: filepath.Join(dir, "config.json"), logf: t.Logf, log: NewLog(t.Logf)}
	h := s.Handler()
	body, end := io.Pipe()
	done := make(chan int)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/extensions/My-Work/allow", body))
		done <- w.Code
	}()
	b, _ := json.Marshal(map[string]string{"code": workOnly})
	end.Write(b[:5]) // it is being read
	s.ext.HandOver(true, d.ext)
	end.Write(b[5:])
	end.Close()
	if code := <-done; code != 503 || d.ext.Status()[0].Allowed {
		t.Errorf("%d %+v", code, d.ext.Status())
	}
	// What was changed just before counts.
	s.ext.HandOver(false, nil)
	callAPI(t, h, "POST", "/v1/extensions/My-Work/allow", map[string]string{"code": workOnly}, 200, nil)
	s.ext.HandOver(true, d.ext)
	if !d.ext.Status()[0].Allowed {
		t.Error("it was lost")
	}
}

// A rule goes by a function of an extension once the person allowed its code here, and a
// computer that manages this one does not learn what it answers.
func TestExtensionFunction(t *testing.T) {
	c := extensionConfig("// @function work(at: text): boolean\nfunction work(c, at) { return c.names.includes(at) }")
	c.Policies[0].Domains = []string{"@rules 2.1", "use work from extension \"My-Work\"", "**.example and work(\"work.example\") -> route"}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	o, err := NewOffline(path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	blocked := func(name string) bool {
		t.Helper()
		var v struct{ Action string }
		for range 20 { // as in TestExtensionAllowed
			if callAPI(t, o.Handler(), "POST", "/v1/test", map[string]string{"name": name}, 200, &v); v.Action == "block" {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	if blocked("work.example") {
		t.Error("it runs though nobody allowed it")
	}
	callAPI(t, o.Handler(), "POST", "/v1/extensions/My-Work/allow", map[string]string{"code": c.Extensions[0].Code}, 200, nil)
	if !blocked("work.example") || blocked("play.example") {
		t.Error("the function is not asked")
	}
}
