package keep

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/worker"
	"github.com/irisariuan/snake-core/shared/inspect"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == worker.Arg {
		os.Exit(worker.Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}

const yes = "function connection(c) { return c.names.includes('a.example') }"

func one(code string) []config.Extension { return []config.Extension{{Name: "My-Work", Code: code}} }

// One that may not run any more ends, also if that cannot be written down.
func TestRevokeUnsaved(t *testing.T) {
	x := New(filepath.Join(t.TempDir(), "gone"), true, t.Logf)
	defer x.Close()
	x.Set(one(yes))
	x.allowed = map[string]allowedCode{"my-work": {Name: "My-Work", Code: yes}}
	if !x.Status()[0].Allowed {
		t.Fatal("not allowed")
	}
	if err := x.Allow("My-Work", nil); err == nil {
		t.Error("no word of the file")
	}
	if x.Status()[0].Allowed {
		t.Error("it still runs")
	}
}

// A copy of the file, as a backup makes it on a new device, allows nothing.
func TestAllowedStaysOnDevice(t *testing.T) {
	defer func(v bool) { marked = v }(marked)
	for _, marked = range []bool{true, false} {
		dir, other := t.TempDir(), t.TempDir()
		allowed := func(dir string) bool { return Read(dir, one(yes), t.Logf).Status()[0].Allowed }
		allow := func(dir string) error {
			x, code := New(dir, true, t.Logf), yes
			defer x.Close()
			x.Set(one(yes))
			return x.Allow("My-Work", &code)
		}
		if err := allow(dir); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, AllowedFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, AllowedFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if on := number(stat(t, dir)) != 0; !allowed(dir) || allowed(other) != (!marked || !on) {
			t.Errorf("marked %v: here %v, copied %v", marked, allowed(dir), allowed(other))
		}
		if err := allow(other); err != nil || !allowed(other) {
			t.Errorf("allowed there: %v %v", err, allowed(other))
		}
		// From before there were marks.
		if err := os.WriteFile(filepath.Join(other, AllowedFile), []byte(`[{"name":"My-Work","code":"`+yes+`"}]`), 0o600); err != nil {
			t.Fatal(err)
		}
		if allowed(other) != (!marked || number(stat(t, other)) == 0) {
			t.Errorf("marked %v: the old form %v", marked, allowed(other))
		}
	}
}

func stat(t *testing.T, dir string) os.FileInfo {
	t.Helper()
	st, err := os.Stat(filepath.Join(dir, AllowedFile))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The calls work under any prefix, and wrap stands before each of them.
func TestRoutes(t *testing.T) {
	x := New(t.TempDir(), true, t.Logf)
	defer x.Close()
	x.Set(one(yes))
	mux, open := http.NewServeMux(), true
	Routes(mux, "/api/extensions", func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !open {
				w.WriteHeader(403)
				return
			}
			h(w, r)
		}
	}, API{
		With: func(f func(*Keeper)) { f(x) },
		Record: func(b json.RawMessage) (c extension.Connection, _ error) {
			var r struct{ Site string }
			err := json.Unmarshal(b, &r)
			c.Names = []string{r.Site}
			return c, err
		},
		Event: func(uint64) (e inspect.Event, ok bool) { return },
	})
	call := func(method, path string, body any, want int) []byte {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/api/extensions"+path, bytes.NewReader(b)))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	var all []View
	if json.Unmarshal(call("GET", "", nil, 200), &all); len(all) != 1 || all[0].Allowed {
		t.Fatalf("%+v", all)
	}
	call("POST", "/my-work/allow", map[string]string{"code": "other"}, 409)
	if json.Unmarshal(call("POST", "/my-work/allow", map[string]string{"code": yes}, 200), &all); !all[0].Allowed {
		t.Fatalf("%+v", all)
	}
	var tried Trial
	x.File = &File{} // so that Warm waits for the process
	x.Warm()
	json.Unmarshal(call("POST", "/try", map[string]any{"code": yes, "record": map[string]any{"site": "a.example", "time": "2026-12-24T10:00:00Z"}}, 200), &tried)
	if tried.Verdict == nil || !tried.Verdict.Yes {
		t.Fatalf("%+v", tried)
	}
	call("POST", "/try", map[string]any{"code": yes, "function": "request", "live": 7}, 400)
	var tested extension.Tested
	json.Unmarshal(call("POST", "/test", map[string]string{"code": yes, "tests": `test("a", (x) => equal(x.connection({ names: ["a.example"] }), true)); test("b", (x) => equal(x.connection({ names: ["a.example"] }), false))`}, 200), &tested)
	if tested.Err != nil || len(tested.Tests) != 2 || !tested.Tests[0].Passed || tested.Tests[1].Passed || tested.Tests[1].Line != 1 {
		t.Fatalf("%+v", tested)
	}
	open = false
	call("GET", "", nil, 403)
	call("POST", "/check", map[string]string{"code": yes}, 403)
}

func TestWatch(t *testing.T) {
	dir := t.TempDir()
	x := New(dir, true, t.Logf)
	defer x.Close()
	x.Set(one(yes))
	code := yes
	if err := x.AllowWith("my-work", &code, Grant{Watch: true}); err != nil {
		t.Fatal(err)
	}
	if v := x.Views()[0]; !v.Allowed || !v.Watch || !x.Host.Watches("My-Work") {
		t.Errorf("%+v", v)
	}
	// A version of Snake before this must not run it for real.
	b, _ := os.ReadFile(filepath.Join(dir, AllowedFile))
	var before struct{ Allowed []struct{ Name string } }
	if err := json.Unmarshal(b, &before); err != nil || len(before.Allowed) != 0 {
		t.Errorf("%v %s", err, b)
	}
	if v := Read(dir, one(yes), t.Logf).Views()[0]; !v.Allowed || !v.Watch {
		t.Errorf("read again: %+v", v)
	}
	x.Set(one(yes + " ")) // the app proposes the same for new code
	if v := x.Views()[0]; v.Allowed || !v.Watch || v.Before == nil {
		t.Errorf("%+v", v)
	}
	if c, err := x.Lines("my-work"); err != nil || !c.Watch {
		t.Errorf("%+v %v", c, err)
	}
	x.Set(one(yes))
	if err := x.Allow("my-work", &code); err != nil {
		t.Fatal(err)
	}
	if v := x.Views()[0]; !v.Allowed || v.Watch || x.Host.Watches("my-work") {
		t.Errorf("%+v", v)
	}
}
