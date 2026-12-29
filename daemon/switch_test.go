package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
)

func TestSwitchStopped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "stopped"), nil, 0o600)
	opened := 0
	sw, err := NewSwitch(path, func() (platform.System, error) {
		opened++
		return nil, errors.New("no interface in this test")
	}, t.Logf)
	if err != nil || opened != 0 || sw.Running() {
		t.Fatalf("a stopped helper must not start: err %v, opened %d", err, opened)
	}
	h := sw.Handler()
	do := func(method, url, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, url, strings.NewReader(body)))
		return w
	}
	w := do("GET", "/v1/status", "")
	var st Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !st.Stopped || st.Tunnels == nil {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/dns/lists", ""); w.Code != 200 {
		t.Fatalf("the built-in DNS lists while stopped: %d", w.Code)
	}
	if w := do("GET", "/v1/sync", ""); SyncsDevices() != (w.Code == 200) {
		t.Fatalf("the sync while stopped: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/records", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("records while stopped: %d", w.Code)
	}
	w = do("GET", "/v1/config", "")
	cfg := config.Default()
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), cfg) != nil {
		t.Fatalf("config %d %s", w.Code, w.Body)
	}
	cfg.Mode = config.ModeConnected
	body, _ := json.Marshal(cfg)
	if w := do("PUT", "/v1/config", string(body)); w.Code != 200 {
		t.Fatalf("save while stopped: %d %s", w.Code, w.Body)
	}
	// What the app does not know stays (keepMITM).
	for body, want := range map[string]int64{`{"mitm":{"on":true}}`: 9, `{}`: 9, `{"mitm":{"keep_bodies":0}}`: 0, `{"mitm":{"keep_bodies":-1}}`: config.KeepAll} {
		cfg.MITM.KeepBodies = 9
		if err := cfg.Save(path); err != nil {
			t.Fatal(err)
		}
		if w := do("PUT", "/v1/config", body); w.Code != 200 {
			t.Fatal(w.Body)
		} else if saved, err := config.Load(path); err != nil || saved.MITM.KeepBodies != want {
			t.Fatalf("%s: %v %v", body, saved, err)
		}
	}
	cfg.MITM.KeepBodies = 0
	for body, want := range map[string]bool{`{"mitm":{"on":true}}`: true, `{"mitm":{"only_watched":false}}`: false} {
		cfg.MITM.OnlyWatched = true
		if err := cfg.Save(path); err != nil {
			t.Fatal(err)
		}
		if w := do("PUT", "/v1/config", body); w.Code != 200 {
			t.Fatal(w.Body)
		} else if saved, err := config.Load(path); err != nil || saved.MITM.OnlyWatched != want {
			t.Fatalf("%s: %v %v", body, saved, err)
		}
	}
	cfg.MITM.OnlyWatched = false
	for body, want := range map[string]bool{`{"mitm":{"on":true}}`: true, `{}`: true, `{"mitm":{"accept_incoming":false}}`: false} {
		cfg.MITM.AcceptIncoming = true
		if err := cfg.Save(path); err != nil {
			t.Fatal(err)
		}
		if w := do("PUT", "/v1/config", body); w.Code != 200 {
			t.Fatal(w.Body)
		} else if saved, err := config.Load(path); err != nil || saved.MITM.AcceptIncoming != want {
			t.Fatalf("%s: %v %v", body, saved, err)
		}
	}
	cfg.MITM.AcceptIncoming = false
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	// No change made from another one's revision goes in unseen.
	off, err := NewOffline(path, NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	// An older program does not take away what is only here (KeepOnlyHere).
	for name, h := range map[string]http.Handler{"stopped": h, "offline": off.Handler()} {
		put := func(body string) bool {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("PUT", "/v1/config", strings.NewReader(body)))
			saved, err := config.Load(path)
			if w.Code != 200 || err != nil || len(saved.Folders) != 1 {
				t.Fatal(name, w.Code, w.Body, err)
			}
			return saved.Folders[0].OnlyHere
		}
		if !put(`{"mode":"connected","only_here_known":true,"folders":[{"name":"f","only_here":true}]}`) || !put(`{"mode":"connected","folders":[{"name":"f"}]}`) {
			t.Error(name, "the mark is gone")
		}
		if put(`{"mode":"connected","only_here_known":true,"folders":[{"name":"f"}]}`) {
			t.Error(name, "the mark cannot be taken away")
		}
	}
	old := httptest.NewRecorder()
	off.Handler().ServeHTTP(old, httptest.NewRequest("PUT", "/v1/config?revision=a-1", strings.NewReader("{}")))
	if w := do("PUT", "/v1/config?revision=a-1", "{}"); w.Code != 409 || old.Code != 409 {
		t.Fatalf("a revision while stopped: %d, offline %d", w.Code, old.Code)
	}
	if saved, err := config.Load(path); err != nil || saved.Mode != config.ModeConnected {
		t.Fatalf("saved %v %v", saved, err)
	}
	if w := do("PUT", "/v1/config", `{"mode":"nonsense"}`); w.Code != 400 {
		t.Fatalf("a bad config must be refused: %d", w.Code)
	}
	if w := do("POST", "/v1/start", ""); w.Code != 500 || opened != 1 {
		t.Fatalf("start that fails: %d %s (opened %d)", w.Code, w.Body, opened)
	}
	if _, err := os.Stat(filepath.Join(dir, "stopped")); err != nil {
		t.Fatal("a failed start must keep the helper stopped")
	}
	os.Remove(filepath.Join(dir, "stopped"))
	if w := do("POST", "/v1/stop", ""); w.Code != 200 {
		t.Fatalf("stop: %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "stopped")); err != nil {
		t.Fatal("stop must be remembered")
	}
}

func TestSwitchRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "stopped"), nil, 0o600)
	sw, err := NewSwitch(path, func() (platform.System, error) { return nil, errors.New("no interface in this test") }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-sw.Restarts():
		t.Fatal("restart reported before it was asked for")
	default:
	}
	for i := 0; i < 2; i++ { // a second request while one waits must not block
		w := httptest.NewRecorder()
		sw.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/restart", nil))
		var got struct{ Restarting bool }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Restarting {
			t.Fatalf("restart answer %d %s", w.Code, w.Body)
		}
	}
	select {
	case <-sw.Restarts():
	default:
		t.Fatal("restart not reported")
	}
}

// closedSys counts how often it is closed.
type closedSys struct {
	*watchSys
	closed *int
}

func (s closedSys) Close() error { *s.closed++; return s.watchSys.Close() }

// Settings that the helper fails with leave it stopped, with its API, so that
// an app can change them; it does not end and start again over and over.
func TestSwitchStartsWithAMistake(t *testing.T) {
	path := saveConfig(t)
	defer func(f func(*config.Config, decide.ASNPrefixes), g func(*config.Config, decide.ASNPrefixes) *decide.Engine) {
		compileAll, compile = f, g
	}(compileAll, compile)
	all, one := compileAll, compile
	for _, what := range []string{"reading the settings", "using them"} {
		if what == "using them" {
			compileAll = all
			compile = func(*config.Config, decide.ASNPrefixes) *decide.Engine { panic("a mistake") }
		} else {
			compileAll = func(*config.Config, decide.ASNPrefixes) { panic("a mistake") }
		}
		opened, closed := 0, 0
		sw, err := NewSwitch(path, func() (platform.System, error) {
			opened++
			return closedSys{newWatchSys(), &closed}, nil
		}, t.Logf)
		if err != nil || sw.Running() || opened != 1 || closed != 1 {
			t.Fatalf("%s: err %v, running %v, opened %d, closed %d", what, err, sw.Running(), opened, closed)
		}
		get := func() (st Status) {
			w := httptest.NewRecorder()
			sw.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/status", nil))
			if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			return st
		}
		if st := get(); !st.Stopped || len(st.Unsupported) != 1 || !strings.Contains(st.Unsupported[0], ErrMistake.Error()) {
			t.Errorf("%s: status %+v", what, st)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), "stopped")); err == nil {
			t.Error("the helper stays stopped after an update that corrects it")
		}
		compileAll, compile = all, one
		if err := sw.Start(); err != nil || !sw.Running() || len(get().Unsupported) != 0 {
			t.Errorf("%s: start with other settings: %v", what, err)
		}
		sw.Close()
	}
}

// A mistake of the moment does not leave routing off.
func TestSwitchStartsAgain(t *testing.T) {
	path := saveConfig(t)
	defer func(f func(*config.Config, decide.ASNPrefixes), w time.Duration) { compileAll, switchRetry = f, w }(compileAll, switchRetry)
	switchRetry = 20 * time.Millisecond
	var tries atomic.Int32
	all := compileAll
	compileAll = func(c *config.Config, a decide.ASNPrefixes) {
		if tries.Add(1) < 3 {
			panic("a mistake")
		}
		all(c, a)
	}
	var opened atomic.Int32
	sw, err := NewSwitch(path, func() (platform.System, error) { opened.Add(1); return newWatchSys(), nil }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	for end := time.Now().Add(5 * time.Second); !sw.Running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("routing stays off")
		}
	}
	if n := opened.Load(); n != 2 {
		t.Errorf("the interface was opened %d times", n)
	}
}

// Neither does an ordinary error of a start by hand meanwhile, and other
// settings are tried at once.
func TestSwitchStartsAgainAfterAnotherError(t *testing.T) {
	path := saveConfig(t)
	defer func(f func(*config.Config, decide.ASNPrefixes), w time.Duration) { compileAll, switchRetry = f, w }(compileAll, switchRetry)
	switchRetry = time.Hour
	all := compileAll
	compileAll = func(*config.Config, decide.ASNPrefixes) { panic("a mistake") }
	busy := false
	sw, err := NewSwitch(path, func() (platform.System, error) {
		if busy {
			return nil, errors.New("interface busy")
		}
		return newWatchSys(), nil
	}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	compileAll, busy = all, true
	if err := sw.Start(); err == nil {
		t.Fatal("started")
	}
	busy = false
	body, _ := json.Marshal(config.Default())
	w := httptest.NewRecorder()
	sw.Handler().ServeHTTP(w, httptest.NewRequest("PUT", "/v1/config", bytes.NewReader(body)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "interface busy") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for end := time.Now().Add(5 * time.Second); !sw.Running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("routing stays off")
		}
	}
}

// A start that panics late leaves no listener behind, which nobody could
// close any more.
func TestStartThatPanicsLateClosesItsListeners(t *testing.T) {
	path := saveConfig(t)
	addr := freeTCP(t)
	c := control.Config{On: true, Port: int(netip.MustParseAddrPort(addr).Port())}
	if err := c.Fill("test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(control.Path(path)); err != nil {
		t.Fatal(err)
	}
	defer func(f func(string) (*config.Server, error)) { loadServer = f }(loadServer)
	loadServer = func(string) (*config.Server, error) { panic("a mistake") }
	sw, err := NewSwitch(path, func() (platform.System, error) { return newWatchSys(), nil }, t.Logf)
	if err != nil || sw.Running() {
		t.Fatal(err, sw.Running())
	}
	defer sw.Close()
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Error("the port for other computers is still open")
	}
}
