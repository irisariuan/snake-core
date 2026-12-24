package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

var authGenerate = auth.GenerateIdentity

// listenSys is fakeSys that can keep server sockets outside its capture.
type listenSys struct{ fakeSys }

func (listenSys) ListenControl(string, string, syscall.RawConn) error { return nil }
func (listenSys) ListenFollowsNetwork() bool                          { return false }

func freeUDP(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// The server's configuration is a file of its own, its private keys
// never leave the helper, and an app that sends it back without them
// keeps the server's identity.
func TestServerAPIKeepsKeysInside(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	sys := listenSys{}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.newServer()
	t.Cleanup(d.srv.Close)
	api := httptest.NewServer(d.Handler())
	defer api.Close()

	put := func(body string) ServerView {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, api.URL+"/v1/server", strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT /v1/server: %s %s", resp.Status, raw)
		}
		if bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatalf("the answer holds a private key: %s", raw)
		}
		var v ServerView
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	p1, p2 := freeUDP(t), freeUDP(t)
	v := put(`{"on":true,"host":"127.0.0.1","port":` + itoa(p1) + `,"mamba_port":` + itoa(p2) + `}`)
	if !v.Status.Running || v.Status.Invite == "" {
		t.Fatalf("status %+v, want a running server with an invite", v.Status)
	}
	if v.Config.Key != "" || v.Config.MambaKey != "" || v.Config.KnockKey != "" {
		t.Fatalf("config %+v holds private keys", v.Config)
	}
	file, err := os.ReadFile(config.ServerPath(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(file, []byte("PRIVATE KEY")) {
		t.Fatal("the server's file has no key")
	}
	// Windows has no mode bits (Go reports 0666); there the folder's
	// access list, set by the installer, keeps the file private.
	if fi, _ := os.Stat(config.ServerPath(path)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the server's file is %v, want 0600", fi.Mode().Perm())
	}
	main, _ := os.ReadFile(path)
	if bytes.Contains(main, []byte("PRIVATE KEY")) {
		t.Fatal("the main configuration holds the server's key")
	}
	// The app sends back what it got, with a device added: same keys,
	// same invite.
	v.Config.Devices = []config.ServerDevice{{Name: "phone", Pin: testDevicePin(t)}}
	raw, _ := json.Marshal(v.Config)
	v2 := put(string(raw))
	if v2.Status.Invite != v.Status.Invite {
		t.Error("the invite changed when the app saved the server back")
	}
	if len(v2.Config.Devices) != 1 || v2.Config.Devices[0].Address == "" {
		t.Errorf("devices %+v, want phone with an address", v2.Config.Devices)
	}
	if st := d.Status(); st.Server == nil || !st.Server.Running {
		t.Errorf("status has no running server: %+v", st.Server)
	}
	// Off stops it.
	if v3 := put(`{"on":false}`); v3.Status.Running {
		t.Error("the server still runs after it was switched off")
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func testDevicePin(t *testing.T) string {
	t.Helper()
	_, _, pin, err := authGenerate("device")
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// Serving keeps the computer awake (unless sleep is allowed) and sets
// the firewall rules only when they change; Close undoes both for good.
func TestServingAwakeAndFirewall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	sys := listenSys{}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.newServer()
	t.Cleanup(d.srv.Close)
	p1, p2 := freeUDP(t), freeUDP(t)
	set := func(allowSleep bool) {
		t.Helper()
		c := &config.Server{On: true, Host: "127.0.0.1", Port: p1, MambaPort: p2, AllowSleep: allowSleep}
		if err := d.SetServer(c, SentParts{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	// A change made from an old reading is refused.
	d.mu.Lock()
	first := d.serverRevision()
	d.mu.Unlock()
	mk := func() *config.Server {
		return &config.Server{On: true, Host: "127.0.0.1", Port: p1, MambaPort: p2}
	}
	if err := d.SetServer(mk(), SentParts{}, first); err != nil {
		t.Fatal(err)
	}
	if err := d.SetServer(mk(), SentParts{}, first); !errors.Is(err, errServerChanged) {
		t.Fatalf("an old revision: %v", err)
	}
	if err := d.SetServer(mk(), SentParts{}, d.Server().Revision); err != nil {
		t.Fatal(err)
	}
	if err := d.SetServer(&config.Server{Host: "127.0.0.1", Port: p1, MambaPort: p2}, SentParts{}, ""); err != nil {
		t.Fatal(err)
	}
	// The WireGuard server: its clients come and go only by their own
	// calls, and a PUT without its part keeps it.
	wgPort := freeUDP(t)
	if err := d.SetServer(&config.Server{WireGuard: config.WireGuard{On: true, Port: wgPort}}, SentParts{WireGuard: true}, ""); err != nil {
		t.Fatal(err)
	}
	profile, err := d.WireGuardAddClient("Tab", "vpn.example.org")
	if err != nil || !strings.Contains(profile, fmt.Sprintf("Endpoint = vpn.example.org:%d\n", wgPort)) {
		t.Fatalf("%v: %s", err, profile)
	}
	if _, err := d.WireGuardAddClient("tab", "vpn.example.org"); err == nil {
		t.Fatal("a name was used twice")
	}
	for _, sent := range []SentParts{{}, {WireGuard: true}} {
		if err := d.SetServer(&config.Server{WireGuard: config.WireGuard{On: true, Port: wgPort}}, sent, ""); err != nil {
			t.Fatal(err)
		}
		if v := d.Server(); !v.WireGuard.Running || len(v.Config.WireGuard.Clients) != 1 || v.Config.WireGuard.PrivateKey != "" {
			t.Fatalf("after a PUT: %+v %+v", v.WireGuard, v.Config.WireGuard)
		}
	}
	if err := d.WireGuardRemoveClient("nobody"); !errors.Is(err, errNoClient) {
		t.Fatalf("removing no one: %v", err)
	}
	if err := d.WireGuardRemoveClient("TAB"); err != nil || len(d.Server().Config.WireGuard.Clients) != 0 {
		t.Fatalf("remove: %v", err)
	}
	if err := d.SetServer(&config.Server{}, SentParts{WireGuard: true}, ""); err != nil || d.Server().WireGuard.Running {
		t.Fatalf("off: %v", err)
	}
	sets := func() int { testRules.Lock(); defer testRules.Unlock(); return testRules.sets }
	before := sets()
	set(false)
	v := d.Server()
	if !v.Serving.Awake || !d.awake.Held() {
		t.Fatalf("serving %+v: not kept awake", v.Serving)
	}
	testRules.Lock()
	rules := testRules.last
	testRules.Unlock()
	var udp []int
	for _, r := range rules {
		if r.Name == "Snake server (UDP)" {
			udp = r.Ports
		}
		if strings.HasPrefix(r.Name, "Snake pairing") && r.RemoteIP != "LocalSubnet" {
			t.Errorf("%s open to %q", r.Name, r.RemoteIP)
		}
	}
	if len(udp) != 2 || udp[0] != p1 || udp[1] != p2 {
		t.Errorf("UDP rule ports %v, want %d %d (rules %+v)", udp, p1, p2, rules)
	}
	n := sets()
	if n != before+1 {
		t.Errorf("%d firewall changes, want 1", n-before)
	}
	set(true) // same rules: no firewall change
	if sets() != n {
		t.Error("the firewall was set again with the same rules")
	}
	if d.Server().Serving.Awake || d.awake.Held() {
		t.Error("allow_sleep: still kept awake")
	}
	set(false)

	// Lost by itself: taken again. Refused after a wake: the status
	// says so, and the next wake tries again.
	fake := d.awake.(*fakeAwake)
	fake.Release()
	awake := func(what string) {
		t.Helper()
		for i := 0; i < 500; i++ {
			if s := d.Server().Serving; s.Awake && s.AwakeError == "" && d.awake.Held() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: not taken again: %+v", what, d.Server().Serving)
	}
	fake.lost()
	awake("lost")
	fake.fail(errors.New("refused"))
	d.renewAwake()
	if s := d.Server().Serving; s.Awake || s.AwakeError != "refused" {
		t.Errorf("after a refused lock: %+v", s)
	}
	time.Sleep(20 * time.Millisecond) // refused a few times
	fake.fail(nil)
	awake("refused")
	set(true) // sleep allowed just as the lock is lost
	fake.lost()
	if s := d.Server().Serving; s.Awake || s.AwakeError != "" {
		t.Errorf("no lock wanted: %+v", s)
	}
	set(false)

	d.stopServing()
	if d.awake.Held() {
		t.Error("held after Close")
	}
	testRules.Lock()
	left := testRules.last
	testRules.Unlock()
	if left != nil {
		t.Errorf("rules left after Close: %+v", left)
	}
	set(false) // a late apply after Close
	if d.awake.Held() {
		t.Error("a late apply took the lock again")
	}
}
