package daemon

import (
	"bytes"
	"encoding/json"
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

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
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
