package daemon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/homesync"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
)

type sharing struct {
	*DeviceSync
	path string
	h    http.Handler
}

func newSharing(t *testing.T, policies ...string) *sharing {
	t.Helper()
	return newSharingAs(t, false, policies...)
}

func newSharingAs(t *testing.T, link bool, policies ...string) *sharing {
	t.Helper()
	cfg := config.Default()
	cfg.UseExits = true
	for i, n := range policies {
		cfg.Policies = append(cfg.Policies, config.Policy{ID: i + 1, Name: n, Enabled: true, Action: config.ActionDirect, Domains: []string{strings.ToLower(n) + ".example"}})
	}
	s := &sharing{path: filepath.Join(t.TempDir(), "client.json")}
	if err := cfg.Save(s.path); err != nil {
		t.Fatal(err)
	}
	s.DeviceSync = newDeviceSync(s.path, NewLog(t.Logf), link)
	t.Cleanup(s.Close)
	s.h = s.Over(http.NotFoundHandler())
	return s
}

func (s *sharing) has(t *testing.T, want string) {
	t.Helper()
	cfg, _, err := s.read()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range cfg.Policies {
		names = append(names, p.Name)
	}
	if got := strings.Join(names, " "); got != want {
		t.Errorf("it has %q, not %q", got, want)
	}
}

// Two devices pair with a home device, one hands its key to the other, and
// their policies become the same, while routing runs and while it does not.
func TestDeviceSync(t *testing.T) {
	d, home := controlDaemon(t, config.Default())
	d.sync.Start()
	_, port, _ := net.SplitHostPort(freeTCP(t))
	if code, b := home("PUT", "/v1/sync/home", `{"on":true,"port":`+port+`}`); code != http.StatusOK {
		t.Fatalf("%d %s", code, b)
	}
	call := func(s *sharing, method, path string, body any) homesync.View {
		t.Helper()
		var v homesync.View
		if b := callAPI(t, s.h, method, path, body, http.StatusOK, &v); strings.Contains(b, "PRIVATE") || strings.Contains(b, "secret") || strings.Contains(b, `"error"`) {
			t.Fatal(b)
		}
		return v
	}
	join := func(s *sharing, name string) homesync.View {
		t.Helper()
		_, b := home("POST", "/v1/sync/home/pair", "{}")
		var st snakeypair.Status
		json.Unmarshal([]byte(b), &st)
		var j struct {
			ID    string
			Enter bool
		}
		callAPI(t, s.h, "POST", "/v1/sync/pair", map[string]any{"where": d.pairListen, "name": name}, http.StatusOK, &j)
		return call(s, "POST", "/v1/sync/pair/"+j.ID+"/answer", snakeypair.Verdict{Entered: st.Enter})
	}
	a, b := newSharing(t, "One"), newSharing(t)
	if v := call(a, "GET", "/v1/sync", nil); v.On || v.Home != "" {
		t.Errorf("%+v", v)
	}
	for _, c := range []string{"POST /v1/sync/now", "POST /v1/sync/key/give", "PUT /v1/sync"} {
		m, p, _ := strings.Cut(c, " ")
		callAPI(t, a.h, m, p, map[string]any{"on": true}, http.StatusConflict, nil)
	}
	if v := join(a, "A"); !v.On || v.Home == "" || !strings.HasSuffix(v.Addr, ":"+port) {
		t.Errorf("%+v", v)
	}
	callAPI(t, a.h, "POST", "/v1/sync/pair", map[string]any{"where": d.pairListen}, http.StatusConflict, nil)
	if v := call(a, "POST", "/v1/sync/now", nil); !v.HasKey || v.Problem != "" {
		t.Errorf("%+v", v)
	}
	join(b, "B")
	if v := call(b, "POST", "/v1/sync/now", nil); v.HasKey || v.Needs != homesync.NeedsKey {
		t.Errorf("%+v", v)
	}
	callAPI(t, b.h, "POST", "/v1/sync/key/give", nil, http.StatusConflict, nil)

	var st snakeypair.Status
	callAPI(t, a.h, "POST", "/v1/sync/key/give", nil, http.StatusOK, &st)
	if v := call(b, "POST", "/v1/sync/now", nil); v.KeyFrom != "A" {
		t.Errorf("%+v", v)
	}
	var j struct{ ID string }
	callAPI(t, b.h, "POST", "/v1/sync/key/take", map[string]any{"name": "B"}, http.StatusOK, &j)
	if x := callAPI(t, b.h, "POST", "/v1/sync/key/take/"+j.ID+"/answer", snakeypair.Verdict{Entered: st.Enter}, http.StatusOK, nil); strings.Contains(x, "secret") || strings.Contains(x, `"error"`) {
		t.Error(x)
	}
	if v := call(b, "POST", "/v1/sync/now", nil); !v.HasKey || v.Problem != "" {
		t.Errorf("%+v", v)
	}
	b.has(t, "One")

	// B routes now.
	r, err := b.Starting(func() (*Daemon, error) { return Start(b.path, newWatchSys(), t.Logf) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	cfg, _, _ := b.read()
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 9, Name: "Two", Enabled: true, Action: config.ActionDirect, Domains: []string{"two.example"}})
	if err := r.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	call(b, "POST", "/v1/sync/now", nil)
	var now struct{ Revision string }
	callAPI(t, b.h, "GET", "/v1/sync", nil, http.StatusOK, &now)
	if _, rev := r.ConfigAt(); now.Revision != rev {
		t.Errorf("the sync says revision %q, the settings %q", now.Revision, rev)
	}
	call(a, "POST", "/v1/sync/now", nil)
	a.has(t, "One Two")
	o, err := NewOffline(a.path, NewLog(t.Logf))
	if err != nil {
		t.Fatal(err)
	}
	cfg = o.Config()
	cfg.Policies = cfg.Policies[1:]
	if err := o.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	call(a, "POST", "/v1/sync/now", nil)
	call(b, "POST", "/v1/sync/now", nil)
	b.has(t, "Two")
	if p := r.Config().Policies; len(p) != 1 {
		t.Errorf("%+v", p)
	}

	// Who manages this computer has no say in it.
	w := httptest.NewRecorder()
	controlled(r.Handler()).ServeHTTP(w, httptest.NewRequest("GET", "/v1/sync", nil))
	if w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	r.Close()
	b.Ended(r)
	b.has(t, "Two")

	if v := call(b, "PUT", "/v1/sync/switches", map[string]any{"own": true}); !v.OwnSwitches {
		t.Errorf("own switches: %+v", v)
	}
	if v := call(b, "PUT", "/v1/sync/dns", map[string]any{"own": true}); !v.OwnDNS {
		t.Errorf("own DNS settings: %+v", v)
	}
	cfg, rev, err := b.read()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policies[0].Enabled, cfg.BlockDoT = !cfg.Policies[0].Enabled, "always"
	const more = 120
	for i := range more {
		cfg.Policies = append(cfg.Policies, config.Policy{ID: 100 + i, Name: fmt.Sprint("A policy with a longer name ", i), Enabled: true, Exit: "direct", Domains: []string{fmt.Sprintf("more%d.example", i)}})
	}
	if _, err := b.save(cfg, rev); err != nil {
		t.Fatal(err)
	}
	var again struct {
		Changes []policysync.SwitchChange `json:"changes"`
		Differs bool                      `json:"differs"`
	}
	callAPI(t, b.h, "PUT", "/v1/sync/switches", map[string]any{"own": false}, http.StatusOK, &again)
	if len(again.Changes) != 1+more {
		t.Fatalf("it does not say what changes: %+v", again)
	}
	if v := call(b, "PUT", "/v1/sync/switches", map[string]any{"own": false, "agreed": again.Changes}); v.OwnSwitches {
		t.Error("the switches are not shared again")
	}
	callAPI(t, b.h, "PUT", "/v1/sync/dns", map[string]any{"own": false}, http.StatusOK, &again)
	if !again.Differs {
		t.Error("it does not ask which settings count")
	}
	if v := call(b, "PUT", "/v1/sync/dns", map[string]any{"own": false, "which": "there"}); v.OwnDNS {
		t.Error("the DNS settings are not shared again")
	}
	if cfg, rev, err = b.read(); err != nil {
		t.Fatal(err)
	}
	cfg.Policies = cfg.Policies[:len(cfg.Policies)-more]
	if _, err := b.save(cfg, rev); err != nil {
		t.Fatal(err)
	}
	what := func(here bool, answer string) map[string]any {
		return map[string]any{"kind": "policy", "id": fmt.Sprint(cfg.Policies[0].ID), "here": here, "answer": answer}
	}
	var asks struct{ Ask *policysync.Ask }
	callAPI(t, b.h, "PUT", "/v1/sync/items", what(true, ""), http.StatusOK, &asks)
	if asks.Ask == nil || asks.Ask.Asks != policysync.AskKeep {
		t.Fatalf("%+v", asks)
	}
	for _, here := range []bool{true, false} {
		answer := ""
		if here {
			answer = policysync.KeepThere
		}
		call(b, "PUT", "/v1/sync/items", what(here, answer))
		var got policysync.KeptHere
		callAPI(t, b.h, "GET", "/v1/sync/items", nil, http.StatusOK, &got)
		if now, _, err := b.read(); err != nil || now.Policies[0].OnlyHere != here || !slices.ContainsFunc(got.Items, func(i policysync.KeptItem) bool { return i.Kind == "policy" && i.Here == here }) {
			t.Errorf("here %v: %+v %v", here, got, err)
		}
	}
	if v := call(b, "PUT", "/v1/sync/tunnels", map[string]any{"on": true}); v.Tunnels == nil || !v.Tunnels.On {
		t.Errorf("%+v", v.Tunnels)
	}
	if v := call(b, "POST", "/v1/sync/tunnels/save", map[string]any{"tunnels": []string{"x"}, "on": true}); !slices.Contains(v.Tunnels.Saved, "x") {
		t.Errorf("%+v", v.Tunnels)
	}
	if v := call(b, "PUT", "/v1/sync/tunnels/share", map[string]any{"exit": "u", "share": "all"}); v.Tunnels.Shares["u"] != policysync.ShareAll {
		t.Errorf("%+v", v.Tunnels)
	}
	callAPI(t, b.h, "PUT", "/v1/sync/tunnels/share", map[string]any{"exit": "u", "share": "?"}, http.StatusBadRequest, nil)
	callAPI(t, b.h, "POST", "/v1/sync/tunnels/use", map[string]any{"tunnel": "x", "missing": "y"}, http.StatusBadRequest, nil)
	if v := call(b, "PUT", "/v1/sync", map[string]any{"on": false}); v.On || v.Home == "" {
		t.Errorf("%+v", v)
	}
	if v := call(b, "DELETE", "/v1/sync", nil); v.On || v.Home != "" || v.HasKey {
		t.Errorf("%+v", v)
	}
	b.has(t, "Two")
}

// A home computer syncs its own policies through itself, also after its port
// changed, and takes itself off its list when that ends.
func TestDeviceSyncHere(t *testing.T) {
	s, other := newSharing(t, "One"), newSharing(t)
	callAPI(t, s.h, "POST", "/v1/sync/here", map[string]any{}, http.StatusBadRequest, nil) // stopped
	d, err := s.Starting(func() (*Daemon, error) { return Start(s.path, newWatchSys(), t.Logf) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	d.sync.Start()
	callAPI(t, s.h, "POST", "/v1/sync/here", map[string]any{}, http.StatusBadRequest, nil) // off
	on := func() {
		t.Helper()
		_, port, _ := net.SplitHostPort(freeTCP(t))
		n, _ := strconv.Atoi(port)
		callAPI(t, d.Handler(), "PUT", "/v1/sync/home", map[string]any{"on": true, "port": n}, http.StatusOK, nil)
	}
	devices := func(want ...string) {
		t.Helper()
		var v synchome.HomeView
		callAPI(t, d.Handler(), "GET", "/v1/sync/home", nil, http.StatusOK, &v)
		var names []string
		for _, c := range v.Devices {
			names = append(names, c.Name)
		}
		if !slices.Equal(names, want) {
			t.Errorf("%q sync here, not %q", names, want)
		}
	}
	on()
	var v struct {
		homesync.View
		Here bool
	}
	if b := callAPI(t, s.h, "POST", "/v1/sync/here", map[string]any{"name": "Desk"}, http.StatusOK, &v); !v.Here || !v.On || strings.Contains(b, "PRIVATE") {
		t.Error(b)
	}
	devices("Desk")
	callAPI(t, s.h, "POST", "/v1/sync/here", map[string]any{}, http.StatusConflict, nil)
	on()
	if b := callAPI(t, s.h, "POST", "/v1/sync/now", nil, http.StatusOK, &v); v.Problem != "" || !v.HasKey {
		t.Error(b)
	}
	v.Here = false
	callAPI(t, other.h, "GET", "/v1/sync", nil, http.StatusOK, &v)
	if v.Here {
		t.Error("a device that does not sync is its own home device")
	}
	callAPI(t, d.Handler(), "PUT", "/v1/sync/home", map[string]any{"on": false}, http.StatusOK, nil)
	if callAPI(t, s.h, "POST", "/v1/sync/now", nil, http.StatusOK, &v); !strings.Contains(v.Problem, "switched off") {
		t.Errorf("%q", v.Problem)
	}
	callAPI(t, s.h, "DELETE", "/v1/sync", nil, http.StatusOK, nil)
	devices()
	s.has(t, "One")

	// Pressed twice.
	on()
	callAPI(t, s.h, "POST", "/v1/sync/here", map[string]any{"name": strings.Repeat("long", 40)}, http.StatusBadRequest, nil)
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() {
			s.h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/sync/here", strings.NewReader(`{"name":"Desk"}`)))
		})
	}
	both.Wait()
	devices("Desk")
}

// It saves only over what it read.
func TestDeviceSyncSavesOver(t *testing.T) {
	s := newSharing(t, "One")
	try := func(change func(*config.Config) error) {
		t.Helper()
		cfg, was, err := s.read()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Policies[0].Name = "Newer"
		if err := change(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := s.save(cfg, was); !errors.Is(err, homesync.ErrMoved) {
			t.Error(err)
		}
		_, now, _ := s.read()
		rev, err := s.save(cfg, now)
		if err != nil {
			t.Error(err)
		}
		if _, now, _ := s.read(); now != rev {
			t.Error("the name of what it saved")
		}
	}
	o, _ := NewOffline(s.path, NewLog(t.Logf))
	try(o.SetConfig)
	_, was, _ := s.read()
	d, err := s.Starting(func() (*Daemon, error) { return Start(s.path, newWatchSys(), t.Logf) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	cfg, _, _ := s.read()
	if _, err := s.save(cfg, was); !errors.Is(err, homesync.ErrMoved) {
		t.Error("routing began meanwhile:", err)
	}
	try(d.SetConfig)
	_, was, _ = s.read()
	d.Close()
	if _, err := s.save(cfg, was); !errors.Is(err, homesync.ErrMoved) {
		t.Error("routing ended meanwhile:", err)
	}
	s.Ended(d)
	if _, err := s.save(cfg, was); !errors.Is(err, homesync.ErrMoved) {
		t.Error(err)
	}
}

func TestDeviceSyncPaths(t *testing.T) {
	s := newSharing(t)
	h := s.Over(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	for path, ours := range map[string]bool{"/v1/sync": true, "/v1/sync/nothing": true, "/v1/sync/homes": true, "/v1/sync/home": false, "/v1/sync/home/pair": false, "/v1/syncs": false, "/v1/status": false} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if (w.Code != http.StatusTeapot) != ours {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

// Away from home the way is the tunnel to the home device, and no other.
func TestDeviceSyncAway(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))
	conf := func(peer string) string {
		return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = " + peer + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:1\n"
	}
	home, work := &tunnelTo{dns: []netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fd00::1")}}, &tunnelTo{}
	d := &Daemon{tunnels: map[string]running{"home": home, "work": work}, cfg: &config.Config{Tunnels: []config.Tunnel{
		{ID: "off", Type: config.TypeWireGuard, Conf: conf(key)}, {ID: "work", Type: config.TypeWireGuard, Conf: conf(other)}, {ID: "home", Type: config.TypeWireGuard, Conf: conf(key)}}}}
	if d.tunnelTo(synchome.Tunnels{WireGuardKey: key}) != running(home) || d.tunnelTo(synchome.Tunnels{}) != nil || d.tunnelTo(synchome.Tunnels{ServerPin: key}) != nil {
		t.Error("the tunnel to the home device")
	}
	for addr, want := range map[string]string{
		"192.168.1.5:7447": "[192.168.1.5:7447 10.9.0.1:7447]", "pc.local:7448": "[10.9.0.1:7448]", "10.9.0.1:7447": "[10.9.0.1:7447]", "nothing": "[]"} {
		var got []string
		for _, a := range homeAddrs(addr, home) {
			got = append(got, a.String())
		}
		if s := "[" + strings.Join(got, " ") + "]"; s != want {
			t.Errorf("%s: %s", addr, s)
		}
	}
}

// Once this device syncs, its settings have a revision while nothing is routed
// too: an app that saves over what came from another device is told.
func TestStoppedRevisions(t *testing.T) {
	path := saveConfig(t)
	os.WriteFile(filepath.Join(filepath.Dir(path), "stopped"), nil, 0o600)
	sw, err := NewSwitch(path, func() (platform.System, error) { return nil, errors.New("no interface in this test") }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sw.Close)
	sw.devices.Close()
	sw.devices = newDeviceSync(path, sw.log, false) // a Mac's is a link, without revisions
	off, err := NewOffline(path, sw.log)
	if err != nil {
		t.Fatal(err)
	}
	off.Devices = sw.devices
	for _, h := range []http.Handler{sw.Handler(), off.Handler()} {
		if b := callAPI(t, h, "GET", "/v1/config", nil, http.StatusOK, nil); strings.Contains(b, `"revision"`) {
			t.Error("a revision that apps from before the sync do not expect")
		}
	}
	revision := func() string {
		var v struct{ Revision string }
		callAPI(t, sw.devices.Over(off.Handler()), "GET", "/v1/sync", nil, http.StatusOK, &v)
		return v.Revision
	}
	if rev := revision(); rev != "" {
		t.Errorf("a revision %q before this device syncs", rev)
	}
	if err := sw.devices.s.Connect(control.Computer{Name: "Home", Addr: "127.0.0.1:1", Pin: "x"}); err != nil {
		t.Fatal(err)
	}
	for i, h := range []http.Handler{sw.Handler(), off.Handler()} {
		cfg := map[string]any{}
		callAPI(t, h, "GET", "/v1/config", nil, http.StatusOK, &cfg)
		put := "/v1/config?revision=" + cfg["revision"].(string)
		if rev := revision(); rev != cfg["revision"] {
			t.Errorf("the sync says revision %q, the settings %q", rev, cfg["revision"])
		}
		came, now, _ := sw.devices.read()
		came.Policies = append(came.Policies, config.Policy{ID: 50 + i, Name: "Came " + itoa(i), Action: config.ActionDirect, Domains: []string{"came.example"}})
		if _, err := sw.devices.save(came, now); err != nil {
			t.Fatal(err)
		}
		callAPI(t, h, "PUT", put, cfg, http.StatusConflict, nil)
		callAPI(t, h, "GET", "/v1/config", nil, http.StatusOK, &cfg)
		cfg["mode"] = config.ModeConnected
		var made struct{ Revision string }
		callAPI(t, h, "PUT", "/v1/config?revision="+cfg["revision"].(string), cfg, http.StatusOK, &made)
		if _, now, _ := sw.devices.read(); made.Revision != now {
			t.Errorf("the save made %q, not %q", made.Revision, now)
		}
		if c, _, _ := sw.devices.read(); c.Policies[len(c.Policies)-1].Name != "Came "+itoa(i) || c.Mode != config.ModeConnected {
			t.Errorf("%+v", c.Policies)
		}
	}
}

// A change that is undone gives the settings a revision of their own, not the one
// they had before: apps follow the revisions from save to save.
func TestStoppedRevisionsDiffer(t *testing.T) {
	x := newDeviceSync(saveConfig(t), NewLog(t.Logf), false)
	defer x.Close()
	seen := map[string]bool{}
	for i := range 6 {
		cfg, now, err := x.read()
		if err != nil || seen[now] {
			t.Fatalf("save %d: revision %q again (%v)", i, now, err)
		}
		seen[now] = true
		cfg.Mode = []string{config.ModeConnected, config.ModeIsolated}[i%2]
		if _, err := x.save(cfg, now); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond) // file times are this coarse on some systems
	}
}

// A mistake that a policy from another device leads to is an error here.
func TestDeviceSyncMistake(t *testing.T) {
	s := newSharing(t, "One")
	d, err := s.Starting(func() (*Daemon, error) { return Start(s.path, newWatchSys(), t.Logf) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	one := compile
	defer func() { compile = one }()
	cfg, now, _ := s.read()
	cfg.Policies[0].Name = "Two"
	d.applying.Lock() // the start is done with it
	compile = func(*config.Config, decide.ASNPrefixes) *decide.Engine { panic("a mistake") }
	d.applying.Unlock()
	if _, err := s.save(cfg, now); !errors.Is(err, ErrMistake) {
		t.Error(err)
	}
}

// A file that cannot be read stops a pairing before it begins.
func TestDeviceSyncDamaged(t *testing.T) {
	s := newSharing(t)
	if err := os.WriteFile(homesync.Path(s.path), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	x := newDeviceSync(s.path, NewLog(t.Logf), false)
	t.Cleanup(x.Close)
	h := x.Over(http.NotFoundHandler())
	callAPI(t, h, "POST", "/v1/sync/pair", map[string]any{"where": "127.0.0.1"}, http.StatusConflict, nil)
	var v homesync.View
	if callAPI(t, h, "POST", "/v1/sync/now", nil, http.StatusOK, &v); v.FileError == "" {
		t.Errorf("%+v", v)
	}
	v = homesync.View{}
	if callAPI(t, h, "DELETE", "/v1/sync", nil, http.StatusOK, &v); v.FileError != "" {
		t.Errorf("%+v", v)
	}
}

// A Mac that is its own home device is the link: the app hands in what is in
// iCloud, and the Mac's settings stay as they are.
func TestDeviceSyncLink(t *testing.T) {
	s := newSharingAs(t, true, "One")
	callAPI(t, s.h, "POST", "/v1/sync/link/join", map[string]any{"doc": map[string]any{}}, http.StatusConflict, nil)
	d, err := s.Starting(func() (*Daemon, error) { return Start(s.path, newWatchSys(), t.Logf) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	d.sync.Start()
	_, port, _ := net.SplitHostPort(freeTCP(t))
	n, _ := strconv.Atoi(port)
	callAPI(t, d.Handler(), "PUT", "/v1/sync/home", map[string]any{"on": true, "port": n}, http.StatusOK, nil)
	type answer struct {
		deviceView
		Joined  bool
		Doc     json.RawMessage
		Version string
	}
	ask := func(method, path string, body any) answer {
		t.Helper()
		var v answer
		if b := callAPI(t, s.h, method, path, body, http.StatusOK, &v); strings.Contains(b, "PRIVATE") || strings.Contains(b, "secret") || v.Revision != "" {
			t.Error(b)
		}
		return v
	}
	ask("POST", "/v1/sync/here", map[string]any{"name": "Mac"})
	if v := ask("POST", "/v1/sync/now", nil); !v.Here || v.Needs != "" || !v.Waiting || v.LinkName != "" || s.Paired() {
		t.Errorf("%+v", v)
	}
	doc := json.RawMessage(`{"format":9,"id":"d","count":3,"profiles":[],"folders":[],"lists":[],"exits":[],"global":{},"tunnels":{},"routers":{},
		"policies":[{"uid":"u","name":"Elsewhere","enabled":true,"exit":"block","domains":["e.example"]}]}`)
	// An older app wrote that, and nobody is the link yet.
	if v := ask("POST", "/v1/sync/link/join", map[string]any{"doc": doc}); v.Joined || v.Needs != homesync.NeedsLink || v.Waiting {
		t.Errorf("%+v", v)
	}
	if v := ask("PUT", "/v1/sync/link", map[string]any{"over": ""}); v.Needs != "" || !v.Waiting {
		t.Errorf("%+v", v)
	}
	if v := ask("POST", "/v1/sync/link/join", map[string]any{"doc": doc}); !v.Joined || !strings.Contains(string(v.Doc), `"history"`) || !v.HasKey {
		t.Errorf("%+v", v)
	}
	if v := ask("POST", "/v1/sync/link/join", map[string]any{"doc": json.RawMessage(`{"format":13}`)}); v.Joined || v.Needs != homesync.NeedsUpdate {
		t.Errorf("%+v", v)
	}
	ask("POST", "/v1/sync/link/arrived", map[string]any{"version": "none"})
	callAPI(t, s.h, "POST", "/v1/sync/anew", nil, http.StatusNotFound, nil)
	s.has(t, "One")
	if link, err := d.sync.Store.Link(); err != nil || link == "" {
		t.Error(link, err)
	}
	callAPI(t, s.h, "DELETE", "/v1/sync", nil, http.StatusOK, nil)
	if link, err := d.sync.Store.Link(); err != nil || link != "" {
		t.Error(link, err)
	}
	callAPI(t, newSharing(t).h, "PUT", "/v1/sync/link", map[string]any{"over": ""}, http.StatusNotFound, nil)
}
