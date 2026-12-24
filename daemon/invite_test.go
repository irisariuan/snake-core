package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
)

// A snakey server that tells its devices a new invite: the helper keeps
// the tunnel's new configuration (saved file and Config) without a
// restart, and an app that saves its older copy afterwards gets the
// newer one kept.
func TestSnakeyTakesNewInvite(t *testing.T) {
	srv, err := snakeytest.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c, err := snakey.Import(srv.Invite, "test mac")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Allow(c.Pin); err != nil {
		t.Fatal(err)
	}
	if err := srv.AllowMamba(c.Pin, c.Mamba.Pub); err != nil {
		t.Fatal(err)
	}
	c.Transports = []string{"mamba"}

	path := t.TempDir() + "/config.json"
	sys := fakeSys{}
	d := &Daemon{sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1), path: path}
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "snk", Name: "Snakey", Type: config.TypeSnakey, Enabled: true, Conf: c.Text()}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "all", Enabled: true, Tunnels: []string{"snk"}}}
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	defer d.apply(config.Default())
	running := func() running {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.tunnels["snk"]
	}
	before := running()
	if before == nil {
		t.Fatalf("not running: %+v", d.Status())
	}

	// Wait until the server's session takes updates in place. The server
	// counts a Mamba session as soon as it answers the handshake, but it
	// learns that the client takes updates only from a notice the client
	// sends after that answer; a Tell before the notice arrives ends the
	// session instead (snakey-protocol mamba serverSession.Update). The
	// client sends the notice before any packet of this connection, and
	// the server reads one client's packets in order, so once the server
	// has answered over the tunnel it has read the notice.
	for end := time.Now().Add(5 * time.Second); srv.Sessions() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server has no session")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := before.DialContext(ctx, "tcp", netip.AddrPortFrom(snakeytest.Gateway, 80).String())
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	said, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || len(said) == 0 {
		t.Fatalf("over the tunnel: %q, %v", said, err)
	}

	// The server stops offering Boa.
	if up, cut := srv.Tell(stripWS(t, srv.Invite)); up != 1 {
		t.Fatalf("%d sessions told, %d cut", up, cut)
	}
	var got string
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		tn, _ := d.Config().Tunnel("snk")
		if got = tn.Conf; got != c.Text() {
			break
		}
		if time.Now().After(end) {
			t.Fatal("Config still has the old conf")
		}
	}
	next, err := snakey.Parse(got)
	if err != nil || next.WS != nil || next.Pin != c.Pin || next.Mamba.Key != c.Mamba.Key {
		t.Fatalf("new conf: %v\n%s", err, got)
	}
	if running() != before {
		t.Fatal("the tunnel restarted")
	}
	var saved *config.Config
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if saved, err = config.Load(path); err == nil {
			if tn, _ := saved.Tunnel("snk"); tn.Conf == got {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatalf("not saved: %v", err)
		}
	}

	// The app saves its older copy (another change): the new conf stays.
	cfg2 := config.Default()
	cfg2.Tunnels = []config.Tunnel{{ID: "snk", Name: "Snakey 2", Type: config.TypeSnakey, Enabled: true, Conf: c.Text()}}
	cfg2.Policies = cfg.Policies
	if err := d.SetConfig(cfg2); err != nil {
		t.Fatal(err)
	}
	if tn, _ := d.Config().Tunnel("snk"); tn.Conf != got || tn.Name != "Snakey 2" {
		t.Fatalf("after the app's save: %+v", tn)
	}
	// A conf the person changed is theirs.
	mine := *next
	mine.MTU = 1300
	cfg3 := config.Default()
	cfg3.Tunnels = []config.Tunnel{{ID: "snk", Name: "Snakey", Type: config.TypeSnakey, Enabled: true, Conf: mine.Text()}}
	cfg3.Policies = cfg.Policies
	if err := d.SetConfig(cfg3); err != nil {
		t.Fatal(err)
	}
	if tn, _ := d.Config().Tunnel("snk"); !strings.Contains(tn.Conf, `"mtu": 1300`) {
		t.Fatalf("the person's conf was replaced: %s", tn.Conf)
	}
}

// stripWS is an invite line without its Boa endpoint.
func stripWS(t *testing.T, line string) string {
	t.Helper()
	const prefix = "snakey-invite:"
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, prefix))
	if err != nil {
		t.Fatal(err)
	}
	var inv map[string]any
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	delete(inv["endpoints"].(map[string]any), "ws_url")
	raw, _ = json.Marshal(inv)
	return prefix + base64.RawURLEncoding.EncodeToString(raw)
}
