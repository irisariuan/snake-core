package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
)

// The commands that edit settings, against a real helper API that is
// not routing (its settings can still be read and saved).
func TestCommands(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "home", Name: "Home", Type: config.TypeWireGuard, Enabled: true,
		Conf: "[Interface]\nPrivateKey = 6M4UR0nkGXf0hJ0nhrKUsDu4ifbTlg5yrhU4ZDIQkUs=\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = 6M4UR0nkGXf0hJ0nhrKUsDu4ifbTlg5yrhU4ZDIQkUs=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:51820\n"}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "Browsers", Enabled: true, Tunnels: []string{"home"}, Apps: []string{"name:Safari"}}}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "stopped"), nil, 0o600)
	sw, err := daemon.NewSwitch(path, func() (platform.System, error) { return nil, os.ErrInvalid }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	*socket = testSocket(dir)
	ln, err := daemon.Listen(*socket, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: sw.Handler()}
	go srv.Serve(ln)
	defer srv.Close()

	load := func() *config.Config {
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, c := range [][]string{{"status"}, {"policies"}, {"tunnels"}, {"config"}, {"mode"}} {
		if err := run(c[0], c[1:]); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
	}
	if err := run("disable", []string{"browsers"}); err != nil || load().Policies[0].Enabled {
		t.Fatalf("disable: %v", err)
	}
	if err := run("enable", []string{"1"}); err != nil || !load().Policies[0].Enabled {
		t.Fatalf("enable: %v", err)
	}
	if err := run("enable", []string{"nothing"}); err == nil {
		t.Fatal("an unknown policy must be an error")
	}
	if err := run("mode", []string{"connected"}); err != nil || load().Mode != config.ModeConnected {
		t.Fatalf("mode: %v", err)
	}
	if err := run("check", []string{"home"}); err == nil {
		t.Fatal("a tunnel that does not run was checked")
	}
	if err := run("check", nil); err == nil {
		t.Fatal("check without a tunnel must be an error")
	}
	ovpn := filepath.Join(dir, "Office VPN.ovpn")
	os.WriteFile(ovpn, []byte("client\ndev tun\nremote vpn.example.org 1194\n"), 0o600)
	t.Setenv("SNAKE_PASSWORD", "secret")
	if err := run("import", []string{ovpn, "-user", "alice"}); err != nil {
		t.Fatalf("import: %v", err)
	}
	c := load()
	if len(c.Tunnels) != 2 || c.Tunnels[1].ID != "office-vpn" || c.Tunnels[1].Type != config.TypeOpenVPN ||
		c.Tunnels[1].Username != "alice" || c.Tunnels[1].Password != "secret" {
		t.Fatalf("imported %+v", c.Tunnels)
	}
	if err := run("remove", []string{"home"}); err == nil {
		t.Fatal("a tunnel a policy uses must not be removed")
	}
	if err := run("remove", []string{"Office VPN"}); err != nil || len(load().Tunnels) != 1 {
		t.Fatalf("remove: %v", err)
	}
	if err := run("activity", nil); err == nil {
		t.Fatal("activity while stopped should say routing is stopped")
	}
	if err := run("lookup", []string{"example.com"}); err == nil {
		t.Fatal("a lookup while stopped should say routing is stopped")
	}
	if err := run("logs", nil); err != nil {
		t.Fatalf("logs: %v", err)
	}
	if err := run("start", nil); err == nil {
		t.Fatal("start must report that the interface could not open")
	}
	client.CloseIdleConnections()
	*socket = filepath.Join(dir, "missing.sock")
	if err := run("status", nil); err == nil || !contains(err.Error(), "not running") {
		t.Fatalf("missing helper: %v", err)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
