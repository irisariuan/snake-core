package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/control"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func controlDaemon(t *testing.T, cfg *config.Config) (*Daemon, func(method, path, body string) (int, string)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	sys := listenSys{}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: cfg, logf: t.Logf, tunnels: map[string]running{}, errs: map[string]string{}, homeKick: make(chan struct{}, 1)}
	d.pairListen = freeTCP(t)
	d.newServer()
	d.newControl()
	t.Cleanup(d.srv.Close)
	t.Cleanup(d.ctl.Close)
	t.Cleanup(func() { d.stopPairing(nil) })
	api := httptest.NewServer(d.Handler())
	t.Cleanup(api.Close)
	return d, func(method, p, body string) (int, string) {
		return callAt(t, http.DefaultClient, method, api.URL+p, body)
	}
}

func callAt(t *testing.T, c *http.Client, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// controller is a client with a key of its own.
func controller(t *testing.T, id tls.Certificate, pin string, alpn ...string) *http.Client {
	t.Helper()
	conf, err := auth.ClientTLS(id, pin, "", alpn...)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&tls.Dialer{Config: conf}).DialContext(ctx, network, addr)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

// A device pairs by icons, manages the computer as far as it may, and is
// refused once removed.
func TestControlByPairedDevice(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "Work", Action: config.ActionDirect, Domains: []string{"example.com"}}, {ID: 2, Name: "Ads", Action: config.ActionBlock, Domains: []string{"ads.example.com"}, Enabled: true}}
	d, call := controlDaemon(t, cfg)

	if code, b := call("POST", "/v1/control/pair", "{}"); code != http.StatusConflict {
		t.Fatalf("pairing while off: %d %s", code, b)
	}
	_, port, _ := net.SplitHostPort(freeTCP(t))
	if code, b := call("PUT", "/v1/control", `{"port":1}`); code != http.StatusBadRequest {
		t.Fatalf("without on: %d %s", code, b)
	}
	code, b := call("PUT", "/v1/control", `{"on":true,"port":`+port+`}`)
	var v ControlView
	json.Unmarshal([]byte(b), &v)
	if code != http.StatusOK || !v.On || !v.Status.Running || strings.Contains(b, "PRIVATE") {
		t.Fatalf("switch on: %d %s", code, b)
	}
	if fi, err := os.Stat(control.Path(d.path)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}

	// Pair: the device's side is the protocol's own.
	code, b = call("POST", "/v1/control/pair", "{}")
	var st snakey.PairStatus
	json.Unmarshal([]byte(b), &st)
	if code != http.StatusOK || !strings.HasPrefix(st.QR, snakey.ControlPrefix) && len(st.Addresses) > 0 {
		t.Fatalf("pair: %d %s", code, b)
	}
	// It is no business of the calls a controller may make.
	if code, _ := call("GET", "/v1/server/pair", ""); code != http.StatusNotFound {
		t.Errorf("the server's pairing shows it: %d", code)
	}
	if code, _ := call("POST", "/v1/server/pair/"+st.ID+"/answer", `{"match":true}`); code != http.StatusNotFound {
		t.Errorf("the server's pairing answers it: %d", code)
	}
	conn, err := net.Dial("tcp", d.pairListen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	s, err := pair.Control.Dial(conn)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, pin, err := auth.GenerateIdentity("Phone")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := tls.X509KeyPair(cert, key)
	for end := time.Now().Add(10 * time.Second); st.State != snakey.PairIcons; time.Sleep(10 * time.Millisecond) {
		_, b := call("GET", "/v1/control/pair", "")
		json.Unmarshal([]byte(b), &st)
		if time.Now().After(end) {
			t.Fatalf("no icons: %s", b)
		}
	}
	if code, b := call("POST", "/v1/control/pair/"+st.ID+"/answer", `{"match":true}`); code != http.StatusOK {
		t.Fatalf("answer: %d %s", code, b)
	}
	if err := s.Send(pair.Message{Type: pair.Match, Device: &pair.Device{Name: "Phone", Pin: pin}}); err != nil {
		t.Fatal(err)
	}
	m, err := s.Recv()
	if err != nil || m.Type != pair.Match || m.Name != "Phone" {
		t.Fatalf("reply %+v, %v", m, err)
	}
	tk, err := control.ParseTicket(m.Invite)
	if err != nil || itoa(tk.Port) != port {
		t.Fatalf("ticket %+v, %v", tk, err)
	}

	base := "https://127.0.0.1:" + port
	phone := controller(t, id, tk.Pin, control.ALPN)
	for _, p := range []string{"/v1/status", "/v1/server", "/v1/policies"} {
		if code, b := callAt(t, phone, "GET", base+p, ""); code != http.StatusOK {
			t.Errorf("GET %s: %d %s", p, code, b)
		}
	}
	for _, p := range []string{"GET /v1/config", "PUT /v1/config", "GET /v1/records", "POST /v1/test", "GET /v1/control", "PUT /v1/control",
		"POST /v1/control/pair", "GET /v1/control/pair", "DELETE /v1/control/controllers/Phone", "POST /v1/stop", "POST /v1/restart",
		"POST /v1/snakey/import", "POST /v1/snakey/pair/join", "GET /v1/home/copies", "POST /v1/home/check", "GET /v1/server/../config", "GET /v1//config"} {
		method, path, _ := strings.Cut(p, " ")
		if code, b := callAt(t, phone, method, base+path, "{}"); code != http.StatusForbidden {
			t.Errorf("%s: %d %s, want 403", p, code, b)
		}
	}
	// The policies' switches.
	code, b = callAt(t, phone, "POST", base+"/v1/policies/1", `{"on":true}`)
	if p, _ := d.Config().Policies[0], 0; code != http.StatusOK || !p.Enabled {
		t.Fatalf("policy on: %d %s", code, b)
	}
	if code, _ := callAt(t, phone, "POST", base+"/v1/policies/9", `{"on":true}`); code != http.StatusNotFound {
		t.Errorf("no such policy: %d", code)
	}
	if v := d.Control(); len(v.Status.Seen) != 1 || v.Status.Seen[0].Name != "Phone" || v.Controllers[0].Name != "Phone" {
		t.Errorf("view %+v", v)
	}

	// Refused: another key, no key, another protocol, a wrong pin.
	c2, k2, pin2, _ := auth.GenerateIdentity("Other")
	id2, _ := tls.X509KeyPair(c2, k2)
	for what, c := range map[string]*http.Client{
		"another key":      controller(t, id2, tk.Pin, control.ALPN),
		"no key":           controller(t, tls.Certificate{}, tk.Pin, control.ALPN),
		"another protocol": controller(t, id, tk.Pin, "h2"),
		"a wrong pin":      controller(t, id, pin2, control.ALPN),
	} {
		if code, b := callAt(t, c, "GET", base+"/v1/status", ""); code == http.StatusOK {
			t.Errorf("%s got in: %s", what, b)
		}
	}

	// Loaded again, it is the same; removed, its open connection too is
	// refused at once.
	if c, err := control.Load(control.Path(d.path)); err != nil || len(c.Controllers) != 1 || !c.On {
		t.Fatalf("file: %+v %v", c, err)
	}
	if code, b := call("DELETE", "/v1/control/controllers/phone", ""); code != http.StatusOK {
		t.Fatalf("remove: %d %s", code, b)
	}
	if code, _ := call("DELETE", "/v1/control/controllers/phone", ""); code != http.StatusNotFound {
		t.Errorf("removed twice: %d", code)
	}
	if code, _ := callAt(t, phone, "GET", base+"/v1/status", ""); code == http.StatusOK {
		t.Error("removed, but still let in")
	}
	if code, b := call("PUT", "/v1/control", `{"on":false}`); code != http.StatusOK || d.Control().Status.Running {
		t.Fatalf("off: %d %s", code, b)
	}
}

// With a profile running, a policy's switch is the profile's.
func TestPolicySwitchInProfile(t *testing.T) {
	cfg := config.Default()
	cfg.ProfileSwitches = true
	cfg.Policies = []config.Policy{{ID: 1, Name: "A", Action: config.ActionBlock, Domains: []string{"a.example"}}, {ID: 2, Name: "B", Action: config.ActionBlock, Domains: []string{"b.example"}}}
	cfg.Profiles = []config.Profile{{ID: 1, Name: "Home", Policies: []int{2}}, {ID: 2, Name: "Trip"}}
	cfg.DefaultProfile = 1
	d, _ := controlDaemon(t, cfg)
	before := d.Config()
	if err := d.SetPolicy(1, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPolicy(2, false); err != nil {
		t.Fatal(err)
	}
	c := d.Config()
	if !slices.Equal(c.Profiles[0].Policies, []int{1}) || len(c.Profiles[1].Policies) != 0 || c.Policies[0].Enabled {
		t.Errorf("profiles %+v, policies %+v", c.Profiles, c.Policies)
	}
	if !slices.Equal(before.Profiles[0].Policies, []int{2}) {
		t.Error("the configuration in use was changed in place")
	}
	if p := d.Policies(); !p[0].On || p[1].On {
		t.Errorf("switches %+v", p)
	}
}

// A file that cannot be read is not replaced.
func TestControlKeepsBadFile(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	path := control.Path(d.path)
	os.WriteFile(path, []byte("{"), 0o600)
	d.startControl()
	if v := d.Control(); v.FileError == "" {
		t.Error("the view does not say so")
	}
	if code, b := call("PUT", "/v1/control", `{"on":true}`); code != http.StatusBadRequest {
		t.Errorf("changed: %d %s", code, b)
	}
	if b, _ := os.ReadFile(path); string(b) != "{" {
		t.Errorf("file replaced: %s", b)
	}
}

func TestControlAllowed(t *testing.T) {
	d, _ := controlDaemon(t, config.Default())
	for a, want := range map[string]bool{
		"192.168.1.5": true, "127.0.0.1": true, "fd00::5": true,
		"8.8.8.8": false, "2001:db8::1": false, "198.18.0.1": false,
		"10.98.0.2": false, "10.99.0.2": false, "10.97.0.2": false, "::ffff:10.97.0.2": false,
	} {
		if got := d.controlAllowed(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}

func TestControlFirewallRules(t *testing.T) {
	rules := firewallRules(nil, &control.Config{On: true})
	var ports []int
	for _, r := range rules {
		if r.RemoteIP != "LocalSubnet" {
			t.Errorf("%s open to %q", r.Name, r.RemoteIP)
		}
		ports = append(ports, r.Ports...)
	}
	if !slices.Equal(ports, []int{pair.Port, 5353, control.DefaultPort}) {
		t.Errorf("ports %v", ports)
	}
	if n := len(firewallRules(nil, &control.Config{})); n != 0 {
		t.Errorf("off: %d rules", n)
	}
}
