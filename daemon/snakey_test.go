package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
)

// The whole way the app takes with an invite, against a real snakey
// server: import makes the device key, the saved tunnel is refused and
// says so in the status, and once the server's owner allows the pin it
// connects without another save.
func TestSnakeyTunnel(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sys := fakeSys{}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	api := httptest.NewServer(d.Handler())
	defer api.Close()

	body, _ := json.Marshal(map[string]string{"invite": srv.Invite, "name": "test mac"})
	resp, err := http.Post(api.URL+"/v1/snakey/import", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var made struct{ Conf, Pin string }
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || json.Unmarshal(raw, &made) != nil || made.Pin == "" || made.Conf == "" {
		t.Fatalf("import: %d %s", resp.StatusCode, raw)
	}
	resp, _ = http.Post(api.URL+"/v1/snakey/import", "application/json", strings.NewReader(`{"invite":"hello","name":"x"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a text that is no invite: %d", resp.StatusCode)
	}
	resp.Body.Close()

	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "snk", Name: "Snakey", Type: config.TypeSnakey, Enabled: true, Conf: made.Conf}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"snk"}, KillSwitch: config.Ptr(true)}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	d.apply(cfg)
	defer d.apply(config.Default())

	status := func() TunnelStatus {
		st := d.Status()
		if !st.Snakey || len(st.Tunnels) != 1 {
			t.Fatalf("status: %+v", st)
		}
		return st.Tunnels[0]
	}
	if ts := status(); !ts.Running || ts.Error == "" || ts.LastHandshake != nil {
		t.Fatalf("before the device is allowed: %+v", ts)
	} else {
		t.Logf("refused: %s", ts.Error)
	}

	if err := srv.Allow(made.Pin); err != nil {
		t.Fatal(err)
	}
	var ts TunnelStatus
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if ts = status(); ts.Error == "" {
			break
		}
	}
	if ts.Error != "" || ts.LastHandshake == nil || ts.Protocol == "" {
		t.Fatalf("after the device is allowed: %+v", ts)
	}

	d.mu.Lock()
	tun := d.tunnels["snk"]
	d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", netip.AddrPortFrom(snakeytest.Gateway, 80).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	said, _ := io.ReadAll(c)
	if string(said) != "snakey "+snakeytest.Device.String() {
		t.Fatalf("the server said %q", said)
	}

	// Restart: a new tunnel object with a new session, which works again.
	resp, err = http.Post(api.URL+"/v1/tunnels/snk/restart", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("restart: %d", resp.StatusCode)
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		d.mu.Lock()
		again := d.tunnels["snk"]
		d.mu.Unlock()
		if again != nil && again != tun {
			if ts = status(); ts.Error == "" && ts.LastHandshake != nil {
				break
			}
		}
	}
	d.mu.Lock()
	again := d.tunnels["snk"]
	d.mu.Unlock()
	if again == nil || again == tun || ts.Error != "" {
		t.Fatalf("after the restart: %+v", ts)
	}
	// A fresh deadline: the restart above can take longer than the
	// first one's 10 s (a device whose Mamba key is not added waits for
	// Mamba and Cobra to time out before Viper).
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	c2, err := again.DialContext(ctx2, "tcp", netip.AddrPortFrom(snakeytest.Gateway, 80).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(10 * time.Second))
	if said, _ := io.ReadAll(c2); string(said) != "snakey "+snakeytest.Device.String() {
		t.Fatalf("after the restart the server said %q", said)
	}
	if err := d.RestartTunnel("nope"); err == nil {
		t.Fatal("restarted a tunnel that does not exist")
	}
}
