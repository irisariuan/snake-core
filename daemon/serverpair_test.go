package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/snakeypair"
)

func freeTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// A device pairs with this computer's server by matching icons: both
// sides see the same icons, and once both confirm, the device is added
// and gets an invite. A "no" on the server's side adds nothing.
func TestServerPairsDeviceByIcons(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	sys := listenSys{}
	d := &Daemon{path: path, sys: sys, eng: engine.New(sys), cfg: config.Default(), logf: t.Logf, homeKick: make(chan struct{}, 1)}
	d.pairListen = freeTCP(t)
	d.newServer()
	t.Cleanup(d.srv.Close)
	t.Cleanup(func() { d.stopPairing(nil) })
	api := httptest.NewServer(d.Handler())
	defer api.Close()

	call := func(method, p, body string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, api.URL+p, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	status := func(p, body string) snakeypair.Status {
		t.Helper()
		method := http.MethodPost
		if body == "" && p == "/v1/server/pair" {
			method = http.MethodGet
		}
		code, raw := call(method, p, body)
		if code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, p, code, raw)
		}
		var st snakeypair.Status
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	waitState := func(want string) snakeypair.Status {
		t.Helper()
		end := time.Now().Add(10 * time.Second)
		for {
			st := status("/v1/server/pair", "")
			if st.State == want {
				return st
			}
			if time.Now().After(end) {
				t.Fatalf("pairing is %q (%s), want %q", st.State, st.Error, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Off: nothing to pair with.
	if code, raw := call(http.MethodPost, "/v1/server/pair", `{}`); code != http.StatusConflict {
		t.Fatalf("pairing with the server off: %d %s", code, raw)
	}
	if code, _ := call(http.MethodGet, "/v1/server/pair", ""); code != http.StatusNotFound {
		t.Fatalf("no pairing yet: %d, want 404", code)
	}
	p1, p2 := freeUDP(t), freeUDP(t)
	if code, raw := call(http.MethodPut, "/v1/server", `{"on":true,"host":"127.0.0.1","port":`+itoa(p1)+`,"mamba_port":`+itoa(p2)+`,"devices":[{"name":"Phone","pin":"`+testDevicePin(t)+`"}]}`); code != http.StatusOK {
		t.Fatalf("PUT /v1/server: %d %s", code, raw)
	}

	pairOnce := func(device string, match bool) (snakeypair.Paired, error, snakeypair.Status) {
		t.Helper()
		st := status("/v1/server/pair", `{}`)
		if st.State != snakeypair.StateWaiting || st.ID == "" {
			t.Fatalf("started %+v, want waiting", st)
		}
		if !slices.Contains(st.Addresses, "127.0.0.1:"+strings.Split(d.pairListen, ":")[1]) {
			t.Errorf("addresses %v lack the server's host", st.Addresses)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		j, err := snakeypair.Join(ctx, d.pairListen, snakeypair.JoinOptions{Name: device, Enter: true})
		if err != nil {
			t.Fatal(err)
		}
		got := waitState(snakeypair.StateIcons)
		if len(got.Icons) != 7 || !slices.Equal(got.Icons, j.Icons) {
			t.Fatalf("server shows %v, device %v", got.Icons, j.Icons)
		}
		type res struct {
			p   snakeypair.Paired
			err error
		}
		done := make(chan res, 1)
		go func() { p, err := j.Answer(snakeypair.Verdict{Match: true}); done <- res{p, err} }()
		status("/v1/server/pair/"+st.ID+"/answer", `{"match":`+map[bool]string{true: "true", false: "false"}[match]+`}`)
		r := <-done
		if match {
			return r.p, r.err, waitState(snakeypair.StateDone)
		}
		return r.p, r.err, waitState(snakeypair.StateFailed)
	}

	// The device's own name is taken (case aside): it gets the next.
	p, err, st := pairOnce("phone", true)
	if err != nil {
		t.Fatalf("device: %v", err)
	}
	if p.Listed != "phone-2" || st.Device != "phone-2" {
		t.Fatalf("listed as %q / %q, want phone-2", p.Listed, st.Device)
	}
	if p.Conf == nil || p.Conf.Pin == "" {
		t.Fatalf("no tunnel configuration: %+v", p.Conf)
	}
	var v ServerView
	_, raw := call(http.MethodGet, "/v1/server", "")
	json.Unmarshal(raw, &v)
	var added *config.ServerDevice
	for i, x := range v.Config.Devices {
		if x.Name == "phone-2" {
			added = &v.Config.Devices[i]
		}
	}
	if added == nil || added.Pin != p.Conf.Pin || added.MambaKey == "" || added.Address == "" {
		t.Fatalf("devices %+v, want phone-2 with the device's pin, Mamba key and an address", v.Config.Devices)
	}
	if len(v.Config.Devices) != 2 {
		t.Fatalf("devices %+v, want 2", v.Config.Devices)
	}

	// The server's owner says the icons differ: nothing is added.
	if _, err, _ := pairOnce("tablet", false); err == nil {
		t.Fatal("the device paired although the server said no")
	}
	_, raw = call(http.MethodGet, "/v1/server", "")
	json.Unmarshal(raw, &v)
	if len(v.Config.Devices) != 2 {
		t.Fatalf("devices %+v after a no, want 2", v.Config.Devices)
	}

	// A connection that is not a device does not end the wait, and a
	// device whose person says no first ends it at once.
	st = status("/v1/server/pair", `{}`)
	junk, err := net.Dial("tcp", d.pairListen)
	if err != nil {
		t.Fatal(err)
	}
	junk.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	junk.Close()
	// One that stays silent does not hold the device up either.
	silent, err := net.Dial("tcp", d.pairListen)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(100 * time.Millisecond)
	if got := status("/v1/server/pair", ""); got.State != snakeypair.StateWaiting {
		t.Fatalf("after a stray connection: %+v, want still waiting", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	j, err := snakeypair.Join(ctx, d.pairListen, snakeypair.JoinOptions{Name: "tablet"})
	if err != nil {
		t.Fatal(err)
	}
	waitState(snakeypair.StateIcons)
	if _, err := j.Answer(snakeypair.Verdict{}); err == nil {
		t.Fatal("no on the device paired anyway")
	}
	if got := waitState(snakeypair.StateFailed); !strings.Contains(got.Error, "device said") {
		t.Fatalf("after the device's no: %+v", got)
	}

	// An app that shows icons to enter says so; the device's person enters
	// them, and nobody answers here.
	st = status("/v1/server/pair", `{"enter":true}`)
	if len(st.Enter) != snakeypair.IconCount {
		t.Fatalf("no icons to enter: %+v", st)
	}
	if j, err = snakeypair.Join(ctx, d.pairListen, snakeypair.JoinOptions{Name: "watch", Enter: true}); err != nil {
		t.Fatal(err)
	}
	var enter snakeypair.Verdict
	for _, i := range st.Enter {
		enter.Icons = append(enter.Icons, i.N)
	}
	if p, err := j.Answer(enter); err != nil || p.Listed != "watch" {
		t.Fatalf("entered: %+v, %v", p, err)
	}
	waitState(snakeypair.StateDone)

	// Remote names are cleaned: control and bidi characters are not kept.
	if goodName("two\u2028lines") || goodName("evil\u202eexe") || goodName("a\x00b") || !goodName("Ann's iPhone") {
		t.Error("goodName lets a bad name through or refuses a good one")
	}

	// The OpenVPN server cannot start here (nothing forwards for it).
	// That is saved all the same, and does not keep a device from
	// pairing: it is let in, so it gets its invite too.
	on := `{"on":true,"host":"127.0.0.1","port":` + itoa(p1) + `,"mamba_port":` + itoa(p2) + `,"openvpn":{"on":true}}`
	if code, raw := call(http.MethodPut, "/v1/server", on); code != http.StatusBadRequest || !strings.Contains(string(raw), "openvpn") {
		t.Fatalf("PUT with an OpenVPN server that cannot start: %d %s", code, raw)
	}
	if p, err, _ := pairOnce("laptop", true); err != nil || p.Listed != "laptop" {
		t.Fatalf("pairing beside an OpenVPN server that cannot start: %+v, %v", p, err)
	}

	// Switching the server off ends a wait, also with that trouble.
	st = status("/v1/server/pair", `{}`)
	if code, raw := call(http.MethodPut, "/v1/server", `{"on":false}`); code != http.StatusBadRequest || !strings.Contains(string(raw), "openvpn") {
		t.Fatalf("PUT off: %d %s", code, raw)
	}
	if got := status("/v1/server/pair", ""); got.ID != st.ID || got.State != snakeypair.StateCanceled {
		t.Fatalf("after off: %+v, want canceled", got)
	}
	if _, err := net.DialTimeout("tcp", d.pairListen, time.Second); err == nil {
		t.Fatal("still listening after the server was switched off")
	}
}
