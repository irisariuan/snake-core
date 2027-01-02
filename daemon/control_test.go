package daemon

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/snakeyserve"
	"github.com/irisariuan/snake-core/shared/synchome"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// No test asks the real network for servers that wait for a device (mDNS).
func init() {
	findNearby = func(context.Context, time.Duration) []snakeypair.Nearby {
		return []snakeypair.Nearby{{Name: "stand-in", Addr: "192.0.2.4:7445"}}
	}
	findComputers = func(context.Context, time.Duration) []snakeypair.Nearby {
		return []snakeypair.Nearby{{Name: "stand-in computer", Addr: "192.0.2.5:7445"}}
	}
}

// Each address of the API has its own search.
func TestNearby(t *testing.T) {
	_, call := controlDaemon(t, config.Default())
	for p, want := range map[string]string{
		"/v1/snakey/pair/nearby": `[{"name":"stand-in","addr":"192.0.2.4:7445"}]`,
		"/v1/computers/nearby":   `[{"name":"stand-in computer","addr":"192.0.2.5:7445"}]`,
	} {
		if code, b := call("GET", p, ""); code != http.StatusOK || strings.TrimSpace(b) != want {
			t.Errorf("%s: %d %s", p, code, b)
		}
	}
}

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
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), mitm: newMITM(path), cfg: cfg, logf: t.Logf, tunnels: map[string]running{}, errs: map[string]string{}, homeKick: make(chan struct{}, 1)}
	d.pairListen = freeTCP(t)
	d.newServer()
	d.newControl()
	d.newSyncHome()
	t.Cleanup(d.srv.Close)
	t.Cleanup(d.ctl.Close)
	t.Cleanup(d.sync.Close)
	t.Cleanup(func() { d.waits.Close(ErrClosed) })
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
	var v control.View
	json.Unmarshal([]byte(b), &v)
	if code != http.StatusOK || !v.On || !v.Status.Running || strings.Contains(b, "PRIVATE") {
		t.Fatalf("switch on: %d %s", code, b)
	}
	if fi, err := os.Stat(control.Path(d.path)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}

	// Pair: the device's side is the protocol's own.
	code, b = call("POST", "/v1/control/pair", "{}")
	var st snakeypair.Status
	json.Unmarshal([]byte(b), &st)
	if code != http.StatusOK || !strings.HasPrefix(st.QR, snakeypair.ControlPrefix) && len(st.Addresses) > 0 {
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
	for end := time.Now().Add(10 * time.Second); st.State != snakeypair.StateIcons; time.Sleep(10 * time.Millisecond) {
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
	for _, p := range []string{"/v1/status", "/v1/server", "/v1/policies", "/v1/config", "/v1/records"} {
		if code, b := callAt(t, phone, "GET", base+p, ""); code != http.StatusOK {
			t.Errorf("GET %s: %d %s", p, code, b)
		}
	}
	// Never who else manages it, other computers through it, its stop, or
	// what is in its intercepted traffic.
	for _, p := range []string{"GET /v1/control", "PUT /v1/control", "POST /v1/control/pair", "GET /v1/control/pair",
		"DELETE /v1/control/controllers/Phone", "POST /v1/start", "POST /v1/stop", "POST /v1/restart",
		"GET /v1/sync/home", "PUT /v1/sync/home", "POST /v1/sync/home/pair", "POST /v1/sync/home/clear", "GET /v1/sync",
		"GET /v1/computers", "POST /v1/computers/pair", "GET /v1/remote/x/status", "GET /v1/server/../control", "GET /v1//control",
		"GET /v1/mitm/live", "PUT /v1/mitm/live", "PUT /v1/mitm/hold", "GET /v1/mitm/live/1/request", "POST /v1/mitm/live/1/go",
		"GET /v1/mitm/live/1/answer", "POST /v1/mitm/live/1/answer", "POST /v1/mitm/send", "GET /v1/mitm/har"} {
		method, path, _ := strings.Cut(p, " ")
		if code, b := callAt(t, phone, method, base+path, "{}"); code != http.StatusForbidden {
			t.Errorf("%s: %d %s, want 403", p, code, b)
		}
	}
	// What it may do besides; the answers are the local API's own.
	for p, want := range map[string]int{`POST /v1/test {"name":"example.com"}`: 200, `POST /v1/rules/check {"text":"app:/no/such/program"}`: 200, `POST /v1/rules/format {"text":"a.example"}`: 200, `POST /v1/colours {"text":"let a","type":"text/javascript"}`: 200, `POST /v1/rules/convert {"text":"a.example"}`: 200,
		`POST /v1/rules/upgrade {"text":"@rules 2\na.example"}`: 200, `POST /v1/rules/upgrade {"text":"a.example"}`: 400, `POST /v1/rules/newest {"text":"a.example","apps":["name:Slack"]}`: 200, `POST /v1/rules/newest {"text":"@rules 2.2"}`: 400,
		`POST /v1/lists/read {"text":"a.example"}`: 200, `POST /v1/lists/text {"name":"x","domains":["a.example"]}`: 200,
		`POST /v1/home/check {}`: 200, `POST /v1/home/copies {}`: 502, `GET /v1/home/copies `: 502, `POST /v1/home/copies/icons {"icons":[1,2,3,4]}`: 502, `POST /v1/snakey/import {}`: 400,
		`GET /v1/follow `: 200, `POST /v1/follow {"router":"x"}`: 400, `POST /v1/follow/stop {"router":"x"}`: 200, `POST /v1/follow/tunnels {"router":"x"}`: 400,
		`POST /v1/follow/own {}`: 400, `POST /v1/follow/back {"router":"x"}`: 400, `POST /v1/follow/edit {}`: 400, `GET /v1/snakey/pair/nearby `: 200, `POST /v1/snakey/pair/join {}`: 400, `POST /v1/snakey/pair/join/x/answer {}`: 404} {
		f := strings.SplitN(p, " ", 3)
		code, b := callAt(t, phone, f[0], base+f[1], f[2])
		if code != want {
			t.Errorf("%s: %d %s, want %d", p, code, b, want)
		}
		if strings.Contains(b, "not on this device") {
			t.Errorf("%s says which files are here: %s", p, b)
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
	if v := d.ctl.View(); len(v.Status.Seen) != 1 || v.Status.Seen[0].Name != "Phone" || v.Controllers[0].Name != "Phone" {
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
	if code, b := call("PUT", "/v1/control", `{"on":false}`); code != http.StatusOK || d.ctl.View().Status.Running {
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

// The profile picked last counts, also before it is applied.
func TestPolicySwitchInWaitingProfile(t *testing.T) {
	cfg := config.Default()
	cfg.ProfileSwitches = true
	cfg.Policies = []config.Policy{{ID: 1, Name: "A", Action: config.ActionBlock, Domains: []string{"a.example"}}}
	cfg.Profiles = []config.Profile{{ID: 1, Name: "Home", Policies: []int{1}}, {ID: 2, Name: "Work"}}
	cfg.ProfilePick = 1
	d, _ := controlDaemon(t, cfg)
	next := *cfg
	next.ProfilePick = 2
	d.mu.Lock()
	d.next = &next
	d.mu.Unlock()
	if d.Policies()[0].On {
		t.Error("shows the profile that runs no more")
	}
}

// A file that cannot be read is not replaced.
func TestControlKeepsBadFile(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	path := control.Path(d.path)
	os.WriteFile(path, []byte("{"), 0o600)
	d.ctl.Start()
	if v := d.ctl.View(); v.FileError == "" {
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
	check := func(when string, want map[string]bool) {
		t.Helper()
		for a, ok := range want {
			if got := d.controlAllowed(netip.MustParseAddr(a)); got != ok {
				t.Errorf("%s: %s: %v", when, a, got)
			}
		}
	}
	check("no server", map[string]bool{
		"192.168.1.5": true, "127.0.0.1": true, "fd00::5": true,
		"8.8.8.8": false, "2001:db8::1": false, "198.18.0.1": false,
		// A home network may be where a server's would be.
		"10.98.0.2": true, "10.99.0.2": true, "10.97.0.2": true,
	})
	d.mu.Lock()
	d.srvConf = &config.Server{On: true, OpenVPN: config.OpenVPN{On: true, Network: " 10.50.0.0/24"},
		WireGuard: config.WireGuard{Clients: []config.WireGuardClient{{Name: "tab"}}}}
	d.mu.Unlock()
	check("servers", map[string]bool{"192.168.1.5": true, "10.98.0.2": false, "10.50.0.2": false, "10.99.0.2": true, "10.97.0.2": false, "::ffff:10.97.0.2": false})
}

// letIn adds a controller without the icons and returns its client.
func letIn(t *testing.T, d *Daemon, name string) (*http.Client, tls.Certificate, string) {
	t.Helper()
	cert, key, pin, err := auth.GenerateIdentity(name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := tls.X509KeyPair(cert, key)
	_, text, _, err := d.ctl.Add(pair.Device{Name: name, Pin: pin}, "")
	if err != nil {
		t.Fatal(err)
	}
	tk, err := control.ParseTicket(text)
	if err != nil {
		t.Fatal(err)
	}
	return controller(t, id, tk.Pin, control.ALPN), id, tk.Pin
}

func learned(t *testing.T, path string) control.Computer {
	t.Helper()
	all, err := control.Computers(control.ComputersPath(path))
	if err != nil || len(all) != 1 {
		t.Fatalf("computers: %v %v", all, err)
	}
	return all[0]
}

// One daemon pairs with another by icons and manages it through the API
// of its own apps, until the other removes it.
func TestManageAnotherComputer(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "Work", Action: config.ActionDirect, Domains: []string{"example.com"}}}
	far, farCall := controlDaemon(t, cfg)
	controlOn(t, far)
	path := filepath.Join(t.TempDir(), "client.json")
	off, err := NewOffline(path, NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(off.Handler())
	defer api.Close()
	call := func(method, p, body string) (int, string) {
		return callAt(t, http.DefaultClient, method, api.URL+p, body)
	}

	if code, b := call("GET", "/v1/computers", ""); code != http.StatusOK || strings.TrimSpace(b) != "[]" {
		t.Fatalf("none yet: %d %s", code, b)
	}
	if code, b := call("POST", "/v1/computers/pair", `{"where":"snakey-pair:127.0.0.1","name":"Tablet"}`); code != http.StatusBadRequest || !strings.Contains(b, "not for managing") {
		t.Errorf("a server's code: %d %s", code, b)
	}
	var st snakeypair.Status
	_, b := farCall("POST", "/v1/control/pair", `{"colors":true}`)
	json.Unmarshal([]byte(b), &st)
	code, b := call("POST", "/v1/computers/pair", `{"where":"snake-control:`+far.pairListen+`","name":"Tablet","colors":true}`)
	var j snakeypair.Joining
	json.Unmarshal([]byte(b), &j)
	if code != http.StatusOK || !j.Enter || len(st.Enter) != snakeypair.EntryCount {
		t.Fatalf("join: %d %s", code, b)
	}
	v, _ := json.Marshal(snakeypair.Verdict{Entered: st.Enter})
	code, b = call("POST", "/v1/computers/pair/"+j.ID+"/answer", string(v))
	var c control.Computer
	json.Unmarshal([]byte(b), &c)
	if code != http.StatusOK || c.ID == "" || strings.Contains(b, "PRIVATE") || strings.Contains(b, "pin") {
		t.Fatalf("answer: %d %s", code, b)
	}
	if fi, err := os.Stat(control.ComputersPath(path)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", fi, err)
	}

	at, on := "/v1/computers/"+c.ID, "/v1/remote/"+c.ID
	if code, b := call("POST", on+"/policies/1", `{"on":true}`); code != http.StatusOK || !far.Config().Policies[0].Enabled {
		t.Errorf("policy there: %d %s", code, b)
	}
	if code, b := call("GET", on+"/server", ""); code != http.StatusOK || !strings.Contains(b, "revision") {
		t.Errorf("server there: %d %s", code, b)
	}
	// What it says about itself stays known, also when it cannot be reached.
	if code, b := call("GET", on+"/status", ""); code != http.StatusOK {
		t.Errorf("status there: %d %s", code, b)
	}
	cert, _, pin, _ := snakeyserve.NewIdentity("server")
	if got := serverPin(&config.Server{Cert: cert}); got != pin || serverPin(&config.Server{}) != "" {
		t.Errorf("server pin %q, not %q", got, pin)
	}
	if got := learned(t, path).Known; got != (control.Known{System: runtime.GOOS}) {
		t.Errorf("learned: %+v", got)
	}
	if code, b := call("PUT", on+"/server", `{"on":false,"mtu":1300}`); code != http.StatusOK || far.Server().Config.MTU != 1300 {
		t.Errorf("set server there: %d %s", code, b)
	}
	// From the revision it was read at, for apps that cannot set If-Match.
	first := "?revision=" + far.Server().Revision
	if code, b := call("PUT", on+"/server"+first, `{"on":false,"mtu":1310}`); code != http.StatusOK || far.Server().Config.MTU != 1310 {
		t.Errorf("set server there from its revision: %d %s", code, b)
	}
	if code, b := call("PUT", on+"/server"+first, `{"on":false,"mtu":1320}`); code != http.StatusConflict || far.Server().Config.MTU != 1310 {
		t.Errorf("set server there from an old revision: %d %s", code, b)
	}
	for _, bad := range []string{"?revision=", "?revision=x;y", "?revision=%zz", "?revision=a%0ab", "?revision=%22"} {
		if code, b := call("PUT", on+"/server"+bad, `{"on":false,"mtu":1330}`); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, b)
		}
	}
	// Its settings, from the revision they were read at, long ones too.
	var cf struct {
		config.Config
		Revision string `json:"revision"`
	}
	_, b = call("GET", on+"/config", "")
	json.Unmarshal([]byte(b), &cf)
	cf.RuleLists = []config.RuleList{{Name: "Long", Domains: []string{}}}
	for i := range 60000 {
		cf.RuleLists[0].Domains = append(cf.RuleLists[0].Domains, "a-rather-long-name-"+itoa(i)+".example.com")
	}
	long, _ := json.Marshal(cf.Config)
	if code, b := call("PUT", on+"/config?revision="+cf.Revision, string(long)); len(long) < 1<<20 || code != http.StatusOK || len(far.Config().RuleLists) != 1 {
		t.Errorf("set config there: %d %.200s", code, b)
	}
	if code, b := call("PUT", on+"/config?revision="+cf.Revision, string(long)); code != http.StatusConflict {
		t.Errorf("an old revision: %d %.200s", code, b)
	}
	if code, b := call("PUT", on+"/config", string(long)); code != http.StatusPreconditionRequired {
		t.Errorf("no revision: %d %.200s", code, b)
	}
	// The apps there need not name a revision; what they get back fits
	// the way here, however it is written.
	cf.RuleLists = []config.RuleList{{Name: strings.Repeat("&", 7<<20)}}
	long, _ = json.Marshal(cf.Config)
	if code, b := farCall("PUT", "/v1/config", strings.ReplaceAll(string(long), `\u0026`, "&")); code != http.StatusOK {
		t.Errorf("an app there: %d %.200s", code, b)
	}
	if code, b := call("GET", on+"/config", ""); code != http.StatusOK || len(b) < 7<<20 {
		t.Errorf("a long one read there: %d %.200s", code, b)
	}
	// What the other side does not allow comes back as it says it.
	for _, p := range []string{"control", "remote/x/status", "%2e%2e/v1/control"} {
		if code, b := call("GET", on+"/"+p, ""); code != http.StatusForbidden || !strings.Contains(b, "computer itself") {
			t.Errorf("%s: %d %s", p, code, b)
		}
	}
	// Its address changes, then it is not there.
	_, port, _ := net.SplitHostPort(c.Addr)
	if code, b := call("PUT", at, `{"name":"Desk","addr":"localhost"}`); code != http.StatusOK || !strings.Contains(b, `"localhost:`+port) || !strings.Contains(b, "Desk") {
		t.Errorf("change: %d %s", code, b)
	}
	for _, a := range []string{"a/b", "x@y", "h:99999", ":5", "a?b", "a#b", "a%zz"} {
		if code, _ := call("PUT", at, `{"addr":"`+a+`"}`); code != http.StatusBadRequest {
			t.Errorf("address %q: %d", a, code)
		}
	}
	call("PUT", at, `{"addr":"`+freeTCP(t)+`"}`)
	if code, b := call("GET", on+"/status", ""); code != http.StatusBadGateway || !strings.Contains(b, "cannot reach Desk") || strings.Contains(b, "refused") {
		t.Errorf("not there: %d %s", code, b)
	}
	call("PUT", at, `{"addr":"127.0.0.1:`+port+`"}`)
	// Another computer at the address: it lacks the key.
	other, _ := controlDaemon(t, config.Default())
	call("PUT", at, `{"addr":"`+controlOn(t, other)+`"}`)
	if code, _ := call("GET", on+"/status", ""); code != http.StatusBadGateway {
		t.Errorf("an impostor: %d", code)
	}
	call("PUT", at, `{"addr":"127.0.0.1:`+port+`"}`)

	if err := far.ctl.Remove("Tablet"); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if code, b := call("GET", on+"/status", ""); code != http.StatusBadGateway || !strings.Contains(b, "let this device manage it any more") {
			t.Errorf("removed there: %d %s", code, b)
		}
	}
	if code, b := call("DELETE", at, ""); code != http.StatusOK || strings.TrimSpace(b) != "[]" {
		t.Errorf("forget: %d %s", code, b)
	}
	if code, _ := call("GET", on+"/status", ""); code != http.StatusNotFound {
		t.Errorf("forgotten: %d", code)
	}
}

// What a computer (or whoever is at its address) answers cannot stop the
// app or make it forget the computer.
func TestOddAnswersOfComputer(t *testing.T) {
	cert, key, pin, _ := auth.GenerateIdentity("far")
	id, _ := tls.X509KeyPair(cert, key)
	mine, myKey, myPin, _ := auth.GenerateIdentity("me")
	allow, _ := auth.NewAllowList([]auth.Device{{Name: "me", Pin: myPin}})
	c := control.Computer{Name: "Desk", Pin: pin, Cert: string(mine), Key: string(myKey)}
	serve := func(answer func(net.Conn)) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		c.Addr = ln.Addr().String()
		go func() {
			if conn, err := ln.Accept(); err == nil {
				defer conn.Close()
				answer(conn)
			}
		}()
	}
	get := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		passOn(rec, httptest.NewRequest("GET", "/v1/remote/x/status", nil), c, func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		})
		return rec
	}
	serve(func(conn net.Conn) {
		tc := tls.Server(conn, auth.ServerTLS(id, allow, control.ALPN))
		http.ReadRequest(bufio.NewReader(tc))
		io.WriteString(tc, "HTTP/1.1 000 x\r\nContent-Length: 0\r\n\r\n")
	})
	if rec := get(); rec.Code != http.StatusBadGateway {
		t.Errorf("status 000: %d %s", rec.Code, rec.Body)
	}
	// An older helper knows a server's revision only as a header.
	match := make(chan string, 1)
	serve(func(conn net.Conn) {
		tc := tls.Server(conn, auth.ServerTLS(id, allow, control.ALPN))
		req, err := http.ReadRequest(bufio.NewReader(tc))
		if err != nil {
			match <- err.Error()
			return
		}
		match <- req.Header.Get("If-Match")
		io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
	})
	passOn(httptest.NewRecorder(), httptest.NewRequest("PUT", "/v1/remote/x/server?revision=abc", strings.NewReader("{}")), c, func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	})
	if got := <-match; got != `"abc"` {
		t.Errorf("If-Match %q", got)
	}
	hold := make(chan struct{})
	defer close(hold)
	serve(func(conn net.Conn) {
		tc := tls.Server(conn, auth.ServerTLS(id, allow, control.ALPN))
		http.ReadRequest(bufio.NewReader(tc))
		io.WriteString(tc, "HTTP/1.1 101 x\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		<-hold
	})
	began := time.Now()
	if rec := get(); rec.Code != http.StatusBadGateway || time.Since(began) > 5*time.Second {
		t.Errorf("status 101: %d %s after %v", rec.Code, rec.Body, time.Since(began))
	}
	serve(func(conn net.Conn) { // protocol_version, before any key
		io.ReadFull(conn, make([]byte, 5))
		conn.Write([]byte{21, 3, 3, 0, 2, 2, 70})
		io.Copy(io.Discard, conn)
	})
	if rec := get(); rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "refused") {
		t.Errorf("a stranger's alert: %d %s", rec.Code, rec.Body)
	}
}

// Whoever accepts but says nothing does not hold the call.
func TestJoinSilentComputer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := snakeypair.JoinControl(ctx, ln.Addr().String(), snakeypair.JoinOptions{Name: "me"}); err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("%v after %v", err, time.Since(began))
	}
}

func controlOn(t *testing.T, d *Daemon) (addr string) {
	t.Helper()
	addr = freeTCP(t)
	_, port, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(port)
	if err := d.ctl.Set(true, n); err != nil {
		t.Fatal(err)
	}
	return addr
}

// A controller never sets the server's keys: the ones in use stay.
func TestControllerSetsNoKeys(t *testing.T) {
	d, call := controlDaemon(t, config.Default())
	addr := controlOn(t, d)
	phone, _, _ := letIn(t, d, "Phone")
	body := `{"on":false,"cert":"x","key":"x","knock_key":"x","mamba_key":"x","ws_path":"x","openvpn":{"ca":"x","ca_key":"x","cert":"x","key":"x","TLS_CRYPT":"x"},"wireguard":{"private_key":"x"}}`
	if code, b := callAt(t, phone, "PUT", "https://"+addr+"/v1/server", body); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, b)
	}
	b, err := os.ReadFile(config.ServerPath(d.path))
	if err != nil || strings.Contains(string(b), `"x"`) {
		t.Errorf("saved: %v %s", err, b)
	}
	// The apps here still may (moving a server's keys).
	k := strings.Repeat("A", 43)
	for _, bad := range []string{"?revision=", "?revision=x;y", "?revision=%zz"} {
		if code, b := call("PUT", "/v1/server"+bad, `{"on":false}`); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, b)
		}
	}
	call("PUT", "/v1/server", `{"on":false,"knock_key":"`+k+`"}`)
	if b, _ := os.ReadFile(config.ServerPath(d.path)); !strings.Contains(string(b), k) {
		t.Errorf("the app's key was not saved: %s", b)
	}
}

// An app that does not know Krait leaves it as it is.
func TestOldAppKeepsKrait(t *testing.T) {
	_, call := controlDaemon(t, config.Default())
	var v struct {
		Config config.Server `json:"config"`
	}
	put := func(body string) {
		t.Helper()
		call("PUT", "/v1/server", body)
		_, b := call("GET", "/v1/server", "")
		v.Config = config.Server{}
		if err := json.Unmarshal([]byte(b), &v); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"on":false,"krait":true,"krait_meet":"https://meet.example.org","krait_stun":["stun.example.org:3478"]}`)
	put(`{"on":false,"host":"vpn.example.org"}`)
	if c := v.Config; !c.Krait || c.KraitMeet != "https://meet.example.org" || len(c.KraitSTUN) != 1 || c.Host != "vpn.example.org" {
		t.Errorf("after an old app's PUT: %+v", c)
	}
	// What this version's own programs send for "off" is not left out.
	off := v.Config
	off.Krait = false
	b, _ := json.Marshal(off)
	put(string(b))
	if v.Config.Krait {
		t.Error("Krait could not be switched off")
	}
}

// Removed while its request is still on the way: refused.
func TestControllerRemovedMidRequest(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "Work", Action: config.ActionDirect, Domains: []string{"example.com"}}}
	d, _ := controlDaemon(t, cfg)
	addr := controlOn(t, d)
	_, id, pin := letIn(t, d, "Phone")
	conf, _ := auth.ClientTLS(id, pin, "", control.ALPN)
	c, err := tls.Dial("tcp", addr, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	body := `{"on":true}`
	io.WriteString(c, "POST /v1/policies/1 HTTP/1.1\r\nHost: x\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body[:4])
	time.Sleep(100 * time.Millisecond)
	if err := d.ctl.Remove("Phone"); err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, body[4:])
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err == nil && resp.StatusCode != http.StatusForbidden {
		t.Errorf("answered %d", resp.StatusCode)
	}
	if d.Config().Policies[0].Enabled {
		t.Error("the policy was switched on")
	}
}

// A switch flipped while the app's new configuration still waits to be
// applied keeps both.
func TestPolicySwitchKeepsWaitingConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "A", Action: config.ActionDirect, Domains: []string{"a.example"}}}
	d, _ := controlDaemon(t, cfg)
	d.applying.Lock() // a tunnel restarts
	done := make(chan error, 2)
	next := config.Default()
	next.Policies = append(slices.Clone(cfg.Policies), config.Policy{ID: 2, Name: "B", Action: config.ActionDirect, Domains: []string{"b.example"}})
	saved := func(ok func(*config.Config) bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if c, err := config.Load(d.path); err == nil && ok(c) {
				// The file is written first; the change is over when this is free.
				d.cfgMu.Lock()
				d.cfgMu.Unlock()
				return
			}
			if time.Now().After(end) {
				t.Fatal("not saved")
			}
		}
	}
	go func() { done <- d.SetConfig(next) }()
	saved(func(c *config.Config) bool { return len(c.Policies) == 2 })
	go func() { done <- d.SetPolicy(1, true) }()
	saved(func(c *config.Config) bool { return c.Policies[0].Enabled })
	// Who reads it now, to change it, gets both too.
	if c := d.Config(); len(c.Policies) != 2 || !c.Policies[0].Enabled || !d.Policies()[0].On {
		t.Errorf("read while it waits: %+v", c.Policies)
	}
	d.applying.Unlock()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	file, _ := config.Load(d.path)
	for what, c := range map[string]*config.Config{"running": d.Config(), "file": file} {
		if len(c.Policies) != 2 || !c.Policies[0].Enabled {
			t.Errorf("%s: %+v", what, c.Policies)
		}
	}
}

// Pairing again that fails leaves the access it had.
func TestFailedPairingAgainKeepsController(t *testing.T) {
	d, _ := controlDaemon(t, config.Default())
	controlOn(t, d)
	_, _, pin, _ := auth.GenerateIdentity("Phone")
	if _, _, _, err := d.ctl.Add(pair.Device{Name: "Phone", Pin: pin}, ""); err != nil {
		t.Fatal(err)
	}
	name, _, undo, err := d.ctl.Add(pair.Device{Name: "Phone", Pin: pin}, "New name")
	if err != nil || name != "New name" {
		t.Fatalf("%q %v", name, err)
	}
	undo()
	if c := d.ctl.View().Controllers; len(c) != 1 || c[0].Name != "Phone" {
		t.Errorf("controllers %+v", c)
	}
	if err := d.ctl.Set(true, pair.Port); err == nil {
		t.Error("the pairing port was taken")
	}
}

func TestControlFirewallRules(t *testing.T) {
	rules := firewallRules(nil, &control.Config{On: true}, nil)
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
	if r := firewallRules(nil, nil, &control.Config{On: true, Port: synchome.DefaultPort}); len(r) != 3 || r[2].Ports[0] != synchome.DefaultPort || r[2].RemoteIP != "LocalSubnet" || !slices.Contains(ServingRules, r[2].Name) {
		t.Errorf("syncing: %+v", r)
	}
	if n := len(firewallRules(nil, &control.Config{}, &control.Config{})); n != 0 {
		t.Errorf("off: %d rules", n)
	}
}

// Every change of the saved configuration gives it another revision; the
// apps of the computer itself need not name one.
func TestConfigRevision(t *testing.T) {
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "t", Name: "T", Type: config.TypeSnakey, Conf: "old"}}
	cfg.Policies = []config.Policy{{ID: 1, Name: "A", Action: config.ActionDirect, Domains: []string{"a.example"}}}
	path := filepath.Join(t.TempDir(), "config.json")
	sys := listenSys{}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), mitm: newMITM(path), cfg: cfg, logf: t.Logf, tunnels: map[string]running{}, errs: map[string]string{}, homeKick: make(chan struct{}, 1), cfgID: "x"}
	seen := map[string]bool{}
	next := func(what string) {
		t.Helper()
		_, rev := d.ConfigAt()
		if rev != d.Status().ConfigRevision || seen[rev] {
			t.Errorf("%s: revision %q, status %q", what, rev, d.Status().ConfigRevision)
		}
		seen[rev] = true
	}
	next("start")
	d.takeInvite("t", "old", "new")
	next("invite")
	if c, _ := d.ConfigAt(); c.Tunnels[0].Conf != "new" {
		t.Errorf("conf %q", c.Tunnels[0].Conf)
	}
	// A refused change leaves the configuration as its revision names it.
	_, at := d.ConfigAt()
	if _, err := d.SetConfigAt(&config.Config{Mode: "nonsense"}, at); err == nil {
		t.Error("nonsense was saved")
	}
	if c, rev := d.ConfigAt(); rev != at || c.Tunnels[0].Conf != "new" {
		t.Errorf("after a refusal: %q (%q before), conf %q", rev, at, c.Tunnels[0].Conf)
	}
	d.mu.Lock()
	d.cfg = config.Default()
	d.cfg.Policies = cfg.Policies
	d.mu.Unlock()
	if err := d.SetPolicy(1, true); err != nil {
		t.Fatal(err)
	}
	next("switch")
	_, was := d.ConfigAt()
	if err := d.SetConfig(config.Default()); err != nil {
		t.Fatal(err)
	}
	next("saved")
	if _, err := d.SetConfigAt(cfg, was); !errors.Is(err, errConfigChanged) {
		t.Errorf("an old revision: %v", err)
	}
	c, now := d.ConfigAt()
	if len(c.Policies) != 0 {
		t.Error("it was saved")
	}
	made, err := d.SetConfigAt(cfg, now)
	if _, rev := d.ConfigAt(); err != nil || made != rev {
		t.Errorf("made %q, now %q: %v", made, rev, err)
	}
	next("saved at a revision")
}
