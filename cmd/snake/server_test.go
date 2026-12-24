package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/config"
)

// fakeHelper answers the server API as the helper does (config and
// package server check and fill the setup), without serving anyone.
type fakeHelper struct {
	mu      sync.Mutex
	c       *config.Server
	problem string // answered to a PUT after it saved
	refuse  bool   // a PUT saves nothing
	lose    bool   // adding a client saves it, but the answer is lost
	pair    map[string]any
	enter   any // the icons to enter, nil as with an older helper
	answers []bool
	rev     int
	openvpn map[string]any // the OpenVPN server's state
	onGet   func()         // runs before a pairing's state is answered
	onAdd   func()         // runs before a client is added
	more    map[string]any // settings only a newer helper has
}

func (h *fakeHelper) set(f func()) { h.mu.Lock(); defer h.mu.Unlock(); f() }

// withMore is c as a newer helper answers it: with a key this version does not know.
func withMore(c config.Server, more map[string]any) map[string]any {
	b, _ := json.Marshal(c)
	var m map[string]any
	json.Unmarshal(b, &m)
	for k, v := range more {
		m[k] = v
	}
	return m
}

func (h *fakeHelper) view() map[string]any {
	v := map[string]any{"config": nil, "status": map[string]any{"running": h.c != nil && h.c.On, "invite": "snakey:secret"},
		"revision": fmt.Sprint("r", h.rev), "openvpn": h.openvpn}
	if h.c != nil {
		v["config"] = h.c.Public()
		if h.more != nil {
			v["config"] = withMore(h.c.Public(), h.more)
		}
	}
	return v
}

func startFake(t *testing.T) *fakeHelper {
	t.Helper()
	h := &fakeHelper{}
	out := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	bad := func(w http.ResponseWriter, msg string) {
		w.WriteHeader(http.StatusBadRequest)
		out(w, map[string]string{"error": msg})
	}
	mux := http.NewServeMux()
	handle := func(pattern string, f http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			h.mu.Lock()
			defer h.mu.Unlock()
			f(w, r)
		})
	}
	handle("GET /v1/server", func(w http.ResponseWriter, r *http.Request) { out(w, h.view()) })
	handle("PUT /v1/server", func(w http.ResponseWriter, r *http.Request) {
		var c config.Server
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			bad(w, err.Error())
			return
		}
		if m := r.Header.Get("If-Match"); m != fmt.Sprintf(`"r%d"`, h.rev) {
			w.WriteHeader(http.StatusConflict)
			out(w, map[string]string{"error": "changed"})
			return
		}
		if h.refuse {
			bad(w, "refused")
			return
		}
		c.KeepSecrets(h.c)
		if err := c.Validate(); err != nil {
			bad(w, err.Error())
			return
		}
		if _, err := server.Fill(&c); err != nil {
			bad(w, err.Error())
			return
		}
		h.c = &c
		h.rev++
		if h.problem != "" {
			bad(w, h.problem)
			return
		}
		out(w, h.view())
	})
	handle("POST /v1/server/openvpn/clients", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name, Host string }
		json.NewDecoder(r.Body).Decode(&q)
		if h.onAdd != nil {
			h.onAdd()
		}
		if nameTaken(h.c, q.Name) != nil {
			bad(w, "a device is already called that")
			return
		}
		if q.Host == "" && h.c.Host == "" {
			bad(w, "set the server's host")
			return
		}
		h.c.OpenVPN.Clients = append(h.c.OpenVPN.Clients, config.OpenVPNClient{Name: q.Name, CN: "c1", Address: "10.99.0.2"})
		if h.lose {
			panic(http.ErrAbortHandler) // no answer
		}
		out(w, map[string]string{"name": q.Name, "profile": "PROFILE of " + q.Name})
	})
	handle("DELETE /v1/server/openvpn/clients/{name}", func(w http.ResponseWriter, r *http.Request) {
		if len(h.c.OpenVPN.Clients) != 1 || h.c.OpenVPN.Clients[0].Name != r.PathValue("name") {
			bad(w, "no client")
			return
		}
		h.c.OpenVPN.Clients = nil
		out(w, h.view())
	})
	handle("POST /v1/server/wireguard/clients", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Name, Host string }
		json.NewDecoder(r.Body).Decode(&q)
		h.c.WireGuard.Clients = append(h.c.WireGuard.Clients, config.WireGuardClient{PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Name: q.Name, Address: "10.97.0.2"})
		out(w, map[string]string{"name": q.Name, "profile": "WG for " + q.Host})
	})
	handle("DELETE /v1/server/wireguard/clients/{name}", func(w http.ResponseWriter, r *http.Request) {
		if len(h.c.WireGuard.Clients) != 1 || h.c.WireGuard.Clients[0].Name != r.PathValue("name") {
			bad(w, "no client")
			return
		}
		h.c.WireGuard.Clients = nil
		out(w, h.view())
	})
	handle("POST /v1/server/pair", func(w http.ResponseWriter, r *http.Request) {
		h.pair = map[string]any{"id": "p1", "state": "waiting", "addresses": []string{"192.168.1.5"}, "nearby": true}
		if h.enter != nil {
			h.pair["enter"] = h.enter
		}
		out(w, h.pair)
	})
	handle("GET /v1/server/pair", func(w http.ResponseWriter, r *http.Request) {
		if h.onGet != nil {
			h.onGet()
		}
		out(w, h.pair)
	})
	handle("POST /v1/server/pair/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Match bool }
		json.NewDecoder(r.Body).Decode(&q)
		h.answers = append(h.answers, q.Match)
		if h.pair["state"] != "icons" && h.pair["older"] == nil {
			bad(w, "no icons to confirm")
			return
		}
		h.pair["state"] = "failed"
		h.pair["error"] = "the icons did not match"
		if q.Match {
			h.pair["state"] = "other"
			delete(h.pair, "error")
		}
		out(w, h.pair)
	})
	handle("POST /v1/server/pair/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if s := h.pair["state"]; s == "waiting" || s == "icons" {
			h.pair["state"] = "canceled"
		}
		out(w, h.pair)
	})
	old := *socket
	// Not t.TempDir: with a long test name its path is too long for a
	// socket on macOS.
	dir, err := os.MkdirTemp("", "snk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	*socket = testSocket(dir)
	ln, err := daemon.Listen(*socket, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() {
		client.CloseIdleConnections()
		srv.Close()
		*socket = old
	})
	return h
}

// screen is what printed has caught so far.
var screen atomic.Value

// awaitPrinted waits until the program printed text, as somebody who types
// an answer does. It runs beside the test, so it only reports.
func awaitPrinted(t *testing.T, text string) {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if s, _ := screen.Load().(string); strings.Contains(s, text) {
			return
		}
	}
	t.Errorf("not printed: %q", text)
}

// printed runs f and returns what it printed to standard output.
func printed(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	got := make(chan string)
	screen.Store("")
	go func() {
		var all []byte
		for b := make([]byte, 4096); ; {
			n, err := r.Read(b)
			all = append(all, b[:n]...)
			screen.Store(string(all))
			if err != nil {
				break
			}
		}
		got <- string(all)
	}()
	err = f()
	os.Stdout = old
	w.Close()
	return <-got, err
}

func snakeServer(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return printed(t, func() error { return run("server", args) })
}

func must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := snakeServer(t, args...)
	if err != nil {
		t.Fatalf("snake server %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func TestServerSettings(t *testing.T) {
	h := startFake(t)
	if out := must(t); !strings.Contains(out, "Snakey server: off") {
		t.Fatalf("new: %s", out)
	}
	// Naming one protocol of a new server keeps the usual ones.
	must(t, "set", "cobra=on", "host=vpn.example.org")
	out := must(t, "on")
	for _, want := range []string{"Snakey server: running", "Mamba 7443/UDP, Cobra 7443/TCP, Viper 4443/UDP", "vpn.example.org", "devices send: everything"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret") {
		t.Fatal("the state shows the invite")
	}
	key := h.c.Key
	must(t, "set", "mamba=9000", "cobra=off", "viper=off", "boa=on", "port=443", "routes=192.168.1.0/24, 10.0.0.0/8",
		"bbr=on", "passthrough=yes", "mtu=1300", "awake=off", "interface=eth1",
		"openvpn-port=1195", "openvpn-tcp=on", "openvpn-network=10.77.0.0/24")
	c := h.c
	if c.MambaPort != 9000 || c.CobraPort != 0 || !c.NoViper || !c.WS || c.Port != 443 || len(c.Routes) != 2 || c.Congestion != "bbr" ||
		!c.Passthrough || c.MTU != 1300 || !c.AllowSleep || c.Gateway.Interface != "eth1" || c.OpenVPN.Port != 1195 ||
		!c.OpenVPN.TCP || c.OpenVPN.Network != "10.77.0.0/24" || c.Host != "vpn.example.org" || c.Key != key || !c.On {
		t.Fatalf("set: %+v", c)
	}
	must(t, "set", "krait=on", "krait-meet=https://meet.example.org", "krait-stun=a.example.org:3478, b.example.org:3478")
	if c := h.c; !c.Krait || c.KraitMeet != "https://meet.example.org" || len(c.KraitSTUN) != 2 {
		t.Fatalf("krait: %+v", c)
	}
	must(t, "set", "krait=off", "krait-stun=")
	if h.c.Krait || h.c.KraitSTUN != nil {
		t.Fatalf("krait off: %+v", h.c)
	}
	must(t, "set", "routes=everything", "mamba=on", "awake=on")
	if h.c.Routes != nil || h.c.MambaPort != 9000 || h.c.AllowSleep {
		t.Fatalf("set again: %+v", h.c)
	}
	for _, bad := range []string{"port=0", "mamba=x", "viper=1", "nothing=1", "host", "mtu=-1"} {
		if _, err := snakeServer(t, "set", bad); err == nil {
			t.Errorf("set %s was accepted", bad)
		}
	}
	startWait = time.Millisecond // the fake starts neither
	must(t, "on", "gateway")
	if out := must(t, "on", "openvpn"); !strings.Contains(out, "OpenVPN server: on, still starting") {
		t.Fatalf("openvpn did not start yet: %s", out)
	}
	startWait = 10 * time.Second
	h.set(func() { h.c.Gateway.On = false })
	time.AfterFunc(300*time.Millisecond, func() {
		h.set(func() { h.openvpn = map[string]any{"on": true, "error": "exit status 1\x1b[31m"} })
	})
	if out := must(t, "on", "openvpn"); !strings.Contains(out, "OpenVPN server: on, but exit status 1?[31m") {
		t.Fatalf("openvpn failed after the answer: %q", out)
	}
	h.set(func() { h.c.Gateway.On = true; h.openvpn = map[string]any{"running": true} })
	startWait = time.Millisecond
	defer func() { startWait = 10 * time.Second }()
	must(t, "off")
	if h.c.On || !h.c.Gateway.On || !h.c.OpenVPN.On {
		t.Fatalf("on/off: %+v", h.c)
	}
	if _, err := snakeServer(t, "on", "everything"); err == nil {
		t.Error("an unknown part was accepted")
	}
}

func TestServerWireGuard(t *testing.T) {
	h := startFake(t)
	startWait = time.Millisecond // the fake starts nothing
	defer func() { startWait = 10 * time.Second }()
	must(t, "set", "wireguard-port=4000", "wireguard-network=10.50.0.0/24")
	if out := must(t, "on", "wireguard"); !strings.Contains(out, "port: 4000/UDP") || !strings.Contains(out, "devices' network: 10.50.0.0/24") {
		t.Fatalf("on: %s", out)
	}
	must(t, "set", "wireguard-network=")
	t.Chdir(t.TempDir())
	must(t, "wireguard", "add", "Old TV", "-host", "vpn.example.org")
	if b, err := os.ReadFile("Old-TV.conf"); err != nil || string(b) != "WG for vpn.example.org" {
		t.Fatalf("profile %q: %v", b, err)
	}
	if out := must(t); !strings.Contains(out, "Old TV  WireGuard  10.97.0.2") {
		t.Fatalf("state: %s", out)
	}
	if _, err := snakeServer(t, "openvpn", "add", "old tv"); err == nil {
		t.Fatal("a name was used twice")
	}
	must(t, "remove", "OLD TV")
	if len(h.c.WireGuard.Clients) != 0 {
		t.Fatal("the client is still there")
	}
}

func TestServerSavedDespiteError(t *testing.T) {
	h := startFake(t)
	h.set(func() { h.problem = "port 443 is taken" })
	if _, err := snakeServer(t, "on"); err == nil || !strings.HasPrefix(err.Error(), "saved, but port 443") {
		t.Fatalf("saved, then an error: %v", err)
	}
	h.set(func() { h.refuse = true })
	if _, err := snakeServer(t, "off"); err == nil || err.Error() != "refused" {
		t.Fatalf("not saved: %v", err)
	}
}

// A newer helper's setup is sent back whole or not at all.
func TestServerOfANewerHelper(t *testing.T) {
	h := startFake(t)
	if _, err := snake(t, "server", "on"); err != nil {
		t.Fatal(err)
	}
	for _, more := range []map[string]any{{"shield": true}, {"shield": false}, {"shield": map[string]any{"on": true}}} {
		h.set(func() { h.more = more })
		rev := h.rev
		if _, err := snake(t, "server", "off"); err == nil || !strings.Contains(err.Error(), "update Snake on this computer") {
			t.Errorf("%v: %v", more, err)
		}
		if h.rev != rev || !h.c.On {
			t.Errorf("%v: the setup was changed", more)
		}
		if _, err := snake(t, "server"); err != nil {
			t.Errorf("%v: showing it: %v", more, err)
		}
	}
	h.set(func() { h.more = nil })
	if _, err := snake(t, "server", "off"); err != nil {
		t.Error(err)
	}
}

func TestServerJSONHidesInvite(t *testing.T) {
	h := startFake(t)
	*asJSON = true
	defer func() { *asJSON = false }()
	must(t, "set", "boa=on")
	out := must(t, "on")
	if h.c.WSPath == "" || strings.Contains(out, h.c.WSPath) {
		t.Fatalf("Boa's path %q is missing or shown: %s", h.c.WSPath, out)
	}
	if strings.Contains(out, "secret") || !strings.Contains(out, `"running": true`) {
		t.Fatalf("state: %s", out)
	}
	if strings.Contains(out, h.c.KnockKey) {
		t.Fatal("the state shows a key")
	}
	if out := must(t, "invite"); !strings.Contains(out, `"snakey:secret"`) {
		t.Fatalf("invite: %s", out)
	}
}

func deviceCode(t *testing.T, name string) (code, pin, key string) {
	t.Helper()
	_, _, pin, err := auth.GenerateIdentity("x")
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"v": 1, "name": name, "pin": pin, "mamba_key": pub.String()})
	return deviceCodePrefix + base64.RawURLEncoding.EncodeToString(b), pin, pub.String()
}

func TestServerDevices(t *testing.T) {
	h := startFake(t)
	must(t, "on")
	code, pin, key := deviceCode(t, "Phone")
	must(t, "add", code)
	if d := h.c.Devices; len(d) != 1 || d[0].Name != "Phone" || d[0].Pin != pin || d[0].MambaKey != key || d[0].Address == "" {
		t.Fatalf("added: %+v", d)
	}
	must(t, "add", code) // the same again changes nothing
	if _, err := snakeServer(t, "add", code, "-name", "Other"); err == nil || len(h.c.Devices) != 1 {
		t.Fatalf("one key, two devices: %v", err)
	}
	_, pin2, _ := deviceCode(t, "")
	if _, err := snakeServer(t, "add", pin2); err == nil {
		t.Fatal("a device without a name was added")
	}
	if _, err := snakeServer(t, "add", pin2, "-name", "phone"); err == nil {
		t.Fatal("a name was used twice")
	}
	if out := must(t, "add", pin2, "-name", "Laptop"); !strings.Contains(out, "without its Mamba key") {
		t.Fatalf("no word about the missing key: %s", out)
	}
	evil, _, _ := deviceCode(t, "a\x1b[2J")
	if _, err := snakeServer(t, "add", evil); err == nil {
		t.Fatal("a name with control characters was accepted")
	}
	if _, err := snakeServer(t, "add", pin2, "-name", ".."); err == nil {
		t.Fatal("a device called .. was added")
	}
	if _, err := snakeServer(t, "add", code[:len(code)-9]); err == nil {
		t.Fatal("a cut code was accepted")
	}
	must(t, "add", "192.168.1.31", "-name", "TV")
	if d := h.c.Gateway.Devices; len(d) != 1 || d[0] != (config.GatewayDevice{Name: "TV", Address: "192.168.1.31"}) {
		t.Fatalf("gateway device: %+v", d)
	}
	if _, err := snakeServer(t, "add", "fe80::1", "-name", "v6"); err == nil {
		t.Fatal("an IPv6 gateway device was accepted")
	}
	must(t, "remove", "tv")
	must(t, "remove", "PHONE")
	if len(h.c.Gateway.Devices) != 0 || len(h.c.Devices) != 1 || h.c.Devices[0].Name != "Laptop" {
		t.Fatalf("removed: %+v", h.c)
	}
	if _, err := snakeServer(t, "remove", "Phone"); err == nil {
		t.Fatal("removing no device must be an error")
	}
}

func TestServerOpenVPNClients(t *testing.T) {
	h := startFake(t)
	must(t, "on")
	file := filepath.Join(t.TempDir(), "a.ovpn")
	if _, err := snakeServer(t, "openvpn", "add", "Old TV", "-o", file); err == nil {
		t.Fatal("added without a host")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file is left after a refusal: %v", err)
	}
	must(t, "openvpn", "add", "Old TV", "-host", "vpn.example.org", "-o", file)
	b, err := os.ReadFile(file)
	if err != nil || string(b) != "PROFILE of Old TV" {
		t.Fatalf("profile %q: %v", b, err)
	}
	if fi, _ := os.Stat(file); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("others can read the profile: %v", fi.Mode())
	}
	if _, err := snakeServer(t, "openvpn", "add", "New", "-host", "h.example", "-o", file); err == nil || len(h.c.OpenVPN.Clients) != 1 {
		t.Fatalf("a file was replaced: %v", err)
	}
	must(t, "remove", "old tv")
	if len(h.c.OpenVPN.Clients) != 0 {
		t.Fatal("the client is still there")
	}
	h.set(func() { h.lose = true })
	lost := filepath.Join(filepath.Dir(file), "b.ovpn")
	if _, err := snakeServer(t, "openvpn", "add", "TV", "-host", "h.example", "-o", lost); err == nil || !strings.Contains(err.Error(), "profile was lost") {
		t.Fatalf("a lost profile: %v", err)
	}
	// The name taken by someone else meanwhile: no advice to remove it.
	h.set(func() {
		h.lose = false
		h.onAdd = func() {
			h.c.OpenVPN.Clients = append(h.c.OpenVPN.Clients, config.OpenVPNClient{Name: "Tab", CN: "c2", Address: "10.99.0.3"})
		}
	})
	if _, err := snakeServer(t, "openvpn", "add", "Tab", "-host", "h.example", "-o", lost); err == nil || strings.Contains(err.Error(), "remove it") {
		t.Fatalf("the name was taken meanwhile: %v", err)
	}
	h.set(func() { h.c.OpenVPN.Clients = nil })

	// Interrupted while the helper adds the client: the profile is kept.
	stop := make(chan os.Signal, 1)
	h.set(func() { h.onAdd = func() { stop <- os.Interrupt; time.Sleep(100 * time.Millisecond) } })
	kept := filepath.Join(filepath.Dir(file), "c.ovpn")
	if _, err := printed(t, func() error { return writeProfile("openvpn", "Box", "h.example", kept, true, stop) }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(kept); string(b) != "PROFILE of Box" {
		t.Fatalf("the profile was lost: %q", b)
	}
	if fileName("../a/b:c") != "-a-b-c" || fileName("..") != "client" {
		t.Fatalf("file names: %q %q", fileName("../a/b:c"), fileName(".."))
	}
}

// Commands at the same time: each change is made on the newest setup.
func TestServerChangesTogether(t *testing.T) {
	h := startFake(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			_, err := changeServer(func(c *config.Server) error {
				a := fmt.Sprintf("192.168.7.%d", i+10)
				c.Gateway.Devices = append(c.Gateway.Devices, config.GatewayDevice{Name: a, Address: a})
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(h.c.Gateway.Devices); n != 8 {
		t.Fatalf("%d of 8 changes are left", n)
	}
}

func TestServerPair(t *testing.T) {
	h := startFake(t)
	pairPoll = 5 * time.Millisecond
	icons := func() {
		h.pair["state"], h.pair["from"] = "icons", "192.168.1.9"
		h.pair["icons"] = []map[string]any{{"n": 3, "name": "anchor"}, {"n": 8, "name": "kite"}}
	}
	pairing := func(stop chan os.Signal) (*net.Conn, chan error, *bytes.Buffer) {
		h.set(func() { h.answers = nil })
		mine, theirs := net.Pipe()
		done := make(chan error, 1)
		var buf bytes.Buffer
		go func() {
			out, err := printed(t, func() error { return pairWith(serverPairing, "", theirs, stop) })
			buf.WriteString(out)
			done <- err
		}()
		return &mine, done, &buf
	}
	state := func() (s any, n int) {
		h.set(func() {
			if h.pair != nil {
				s = h.pair["state"]
			}
			n = len(h.answers)
		})
		return
	}

	// A yes typed before the icons are there answers nothing.
	in, done, out := pairing(nil)
	io.WriteString(*in, "yes\n")
	h.set(icons)
	time.Sleep(100 * time.Millisecond)
	if s, n := state(); s != "icons" || n != 0 {
		t.Fatalf("answered before the icons were shown: %v %d", s, n)
	}
	io.WriteString(*in, "what\nyes\n")
	for s, _ := state(); s != "other"; s, _ = state() {
		time.Sleep(time.Millisecond)
	}
	h.set(func() { h.pair["state"], h.pair["device"] = "done", "Phone" })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.168.1.5", "1. anchor", "2. kite", "Write yes or no", "paired: Phone"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("no %q in:\n%s", want, out)
		}
	}

	// Nor does one typed while the state that brings them is read.
	in, done, _ = pairing(nil)
	io.WriteString(*in, "\n") // the reader runs
	h.set(func() {
		h.onGet = func() {
			h.onGet = nil
			io.WriteString(*in, "yes\n")
			time.Sleep(20 * time.Millisecond)
			icons()
		}
	})
	time.Sleep(200 * time.Millisecond)
	if s, n := state(); s != "icons" || n != 0 {
		t.Fatalf("a line typed during the poll answered: %v %d", s, n)
	}
	(*in).Close()
	<-done

	in, done, _ = pairing(nil)
	io.WriteString(*in, "\n")
	h.set(icons)
	time.Sleep(50 * time.Millisecond)
	io.WriteString(*in, "no\n")
	if err := <-done; err == nil || !strings.Contains(err.Error(), "did not match") || h.answers[0] {
		t.Fatalf("no: %v %v", err, h.answers)
	}

	// No one left to answer, and Ctrl-C: the helper stops waiting.
	in, done, _ = pairing(nil)
	io.WriteString(*in, "\n")
	(*in).Close()
	h.set(icons)
	if err := <-done; err == nil || h.pair["state"] != "canceled" || len(h.answers) != 0 {
		t.Fatalf("end of input: %v %v", err, h.pair)
	}
	stop := make(chan os.Signal, 1)
	stop <- os.Interrupt
	_, done, _ = pairing(stop)
	if err := <-done; err == nil || h.pair["state"] != "canceled" {
		t.Fatalf("interrupt: %v %v", err, h.pair)
	}
}

// The icons to enter are shown at once and nobody answers here; only a
// device of an older version brings questions.
func TestServerPairEnter(t *testing.T) {
	h := startFake(t)
	pairPoll = 5 * time.Millisecond
	h.set(func() {
		h.enter = []map[string]any{{"n": 6, "color": 0}, {"n": 0, "color": 3}, {"n": 1, "color": 2}, {"n": 6, "color": 1}, {"n": 8, "color": 4}}
	})
	older := func() {
		h.pair["older"] = map[string]any{"from": "192.168.1.9:5", "icons": []map[string]any{{"n": 3, "name": "anchor"}}}
	}
	run := func() (io.WriteCloser, chan error, *bytes.Buffer) {
		mine, theirs := net.Pipe()
		done := make(chan error, 1)
		var buf bytes.Buffer
		go func() {
			out, err := printed(t, func() error { return pairWith(serverPairing, "", theirs, nil) })
			buf.WriteString(out)
			done <- err
		}()
		time.Sleep(50 * time.Millisecond)
		return mine, done, &buf
	}
	end := func() { h.pair["state"], h.pair["device"] = "done", "Phone" }

	// Input that ends does not end the wait: there is nothing to answer.
	in, done, out := run()
	in.Close()
	time.Sleep(50 * time.Millisecond)
	h.set(end)
	if err := <-done; err != nil || !strings.Contains(out.String(), "Red Key · Blue Fork · Green Gaze · Yellow Key · Purple Private Route") || strings.Contains(out.String(), "same?") {
		t.Fatalf("%v\n%s", err, out)
	}

	// No to an older device: the wait goes on and nothing is answered.
	in, done, out = run()
	h.set(older)
	time.Sleep(50 * time.Millisecond)
	io.WriteString(in, "no\n")
	time.Sleep(50 * time.Millisecond)
	h.set(end)
	if err := <-done; err != nil || len(h.answers) != 0 || !strings.Contains(out.String(), "older version") || strings.Contains(out.String(), "anchor") {
		t.Fatalf("%v %v\n%s", err, h.answers, out)
	}

	// Yes, and then they are the same.
	in, done, out = run()
	h.set(older)
	time.Sleep(50 * time.Millisecond)
	io.WriteString(in, "yes\n")
	time.Sleep(50 * time.Millisecond)
	io.WriteString(in, "yes\n")
	time.Sleep(50 * time.Millisecond)
	h.set(end)
	if err := <-done; err != nil || len(h.answers) != 1 || !h.answers[0] || !strings.Contains(out.String(), "1. anchor") {
		t.Fatalf("%v %v\n%s", err, h.answers, out)
	}

	// It leaves while the question is open.
	h.set(func() { h.answers = nil })
	in, done, out = run()
	h.set(older)
	time.Sleep(50 * time.Millisecond)
	h.set(func() { delete(h.pair, "older"); h.pair["older_refused"] = true })
	time.Sleep(50 * time.Millisecond)
	io.WriteString(in, "yes\n")
	time.Sleep(50 * time.Millisecond)
	h.set(end)
	if err := <-done; err != nil || len(h.answers) != 0 || !strings.Contains(out.String(), "has gone") || !strings.Contains(out.String(), "turned away") {
		t.Fatalf("%v %v\n%s", err, h.answers, out)
	}
}

func TestTunnelName(t *testing.T) {
	for name, want := range map[string]string{
		"Tab": "Tab", "Old TV": "Old-TV", "Johns-Android-Phone": "Johns-Android-P",
		"Müller": "M-ller", "電視": "client", "..a/b": "a-b", "Living room TV 2": "Living-room-TV",
	} {
		if got := tunnelName(name); got != want {
			t.Errorf("%q: %q, not %q", name, got, want)
		}
	}
}

func TestDeviceCode(t *testing.T) {
	pin := auth.PinPrefix + strings.Repeat("A", 43)
	for _, d := range []config.ServerDevice{{Name: "Ann's PC??>", Pin: pin, MambaKey: "k="}, {Pin: pin}} {
		got, err := parseDevice(codeOf(d))
		if err != nil || got.Name != d.Name || got.Pin != d.Pin || got.MambaKey != d.MambaKey {
			t.Errorf("%+v came back as %+v: %v", d, got, err)
		}
	}
}

func TestStaleProfiles(t *testing.T) {
	ov := func(port int, tcp bool, clients int) *config.Server {
		return &config.Server{OpenVPN: config.OpenVPN{Port: port, TCP: tcp, Clients: make([]config.OpenVPNClient, clients)}}
	}
	wg := func(port, clients int) *config.Server {
		return &config.Server{WireGuard: config.WireGuard{Port: port, Clients: make([]config.WireGuardClient, clients)}}
	}
	for i, c := range []struct {
		was, is *config.Server
		want    string
	}{
		{ov(0, false, 1), ov(config.DefaultOpenVPNPort, false, 1), ""},
		{ov(0, false, 1), ov(1195, false, 1), "OpenVPN"},
		{ov(0, false, 1), ov(0, true, 1), "OpenVPN"},
		{ov(0, false, 0), ov(1195, true, 0), ""},
		{wg(0, 1), wg(config.DefaultWireGuardPort, 1), ""},
		{wg(0, 1), wg(4000, 1), "WireGuard"},
		{wg(0, 0), wg(4000, 0), ""},
	} {
		if got := strings.Join(staleProfiles(c.was, c.is), ","); got != c.want {
			t.Errorf("%d: %q, want %q", i, got, c.want)
		}
	}
}

// The change is saved though a part cannot start: the profiles are dead
// all the same, and the person is told.
func TestStaleProfilesToldDespiteError(t *testing.T) {
	h := startFake(t)
	must(t, "set", "mtu=0")
	must(t, "wireguard", "add", "TV", "-host", "vpn.example.org", "-o", filepath.Join(t.TempDir(), "tv.conf"))
	told := func(args ...string) string {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stderr
		os.Stderr = w
		snakeServer(t, args...)
		os.Stderr = old
		w.Close()
		b, _ := io.ReadAll(r)
		return string(b)
	}
	h.set(func() { h.problem = "port 443 is taken" })
	if got := told("set", "wireguard-port=4000"); !strings.Contains(got, "WireGuard profiles") {
		t.Errorf("saved with an error: %q", got)
	}
	h.set(func() { h.problem, h.refuse = "", true })
	if got := told("set", "wireguard-port=4001"); got != "" {
		t.Errorf("not saved: %q", got)
	}
}

// Icons this command does not know are refused, never drawn.
func TestToEnter(t *testing.T) {
	good := `{"n":1,"color":0},{"n":2,"color":1},{"n":63,"color":4},{"n":0,"color":2}`
	for last, want := range map[string]bool{
		`{"n":5,"color":3}`: true, `{"n":64,"color":3}`: false, `{"n":-1,"color":3}`: false, `{"n":5,"color":5}`: false, `{"n":5,"color":-1}`: false,
	} {
		if _, ok := toEnter([]byte("[" + good + "," + last + "]")); ok != want {
			t.Errorf("%s: %v", last, ok)
		}
	}
	if _, ok := toEnter(nil); ok {
		t.Error("nothing is not icons")
	}
}
