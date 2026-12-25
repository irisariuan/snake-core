package engine

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/inspect"
)

func resolver() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.53")} }

// A request sent again goes the way of the app's own, and nowhere else.
func TestSentAgain(t *testing.T) {
	r, m := mitmRig(t)
	app := config.App{Path: "/bin/app"}
	r.e.real = resolver
	hub := &m.Hub
	hub.SetContent(true)
	hub.After(0)
	x := inspect.Begin(inspect.Options{Hub: hub, App: app, Host: "video.example"})
	req, _ := http.NewRequest("GET", "https://video.example/a", nil)
	x.Request(req, "video.example")
	x.Finish(nil)
	d, err := hub.Draft(hub.After(0).Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	send := func(url string) inspect.Event {
		t.Helper()
		d.URL = url
		id, err := m.Send(d, r.e, nil)
		if err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if ev, ok := hub.Event(id); ok && ev.Done {
				if !ev.Again || ev.App.(config.App).Path != app.Path {
					t.Fatalf("%+v", ev)
				}
				return ev
			}
		}
		t.Fatal("no end")
		return inspect.Event{}
	}
	since := newest(r.e)
	if ev := send("https://video.example/a"); ev.Status != 200 || ev.RespBody != "tokyo" {
		t.Fatalf("%+v", ev)
	}
	if rec := last(t, r.e, since, secure); rec.Via != "tokyo" || rec.App.Path != app.Path || rec.Intercepted {
		t.Fatalf("%+v", rec)
	}
	r.w.mu.Lock()
	asked := slices.Clone(r.w.asked)
	r.w.mu.Unlock()
	if len(asked) == 0 || slices.ContainsFunc(asked, func(s string) bool { return strings.HasPrefix(s, "direct") && strings.Contains(s, "video") }) {
		t.Fatalf("asked %v", asked)
	}
	if ev := send("https://plain.example/"); ev.RespBody != "direct" {
		t.Fatalf("%+v", ev)
	}
	// The certificate has to be the site's.
	if ev := send("https://ads.example/"); ev.Status != 0 || !strings.Contains(ev.Error, "certificate") {
		t.Fatalf("%+v", ev)
	}
	// Another port says nothing of what the site does at 443.
	send("https://plain.example:8443/")
	// An address says no name: it goes as the app's own connection to it.
	since = newest(r.e)
	send("https://203.0.113.10/")
	if rec := last(t, r.e, since, secure); rec.Via != "tokyo" || rec.Name != "video.example" && rec.Name != "edge.cdn.example" {
		t.Fatalf("%+v", rec)
	}
	// The kill switch holds.
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if ev := send("https://video.example/a"); ev.Status != 0 || ev.Error == "" {
		t.Fatalf("%+v", ev)
	}
}

func TestSentAgainBlocked(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "No ads", Enabled: true, Action: config.ActionDirect, Domains: []string{"drop[type=pretend]:ads.example"}}})
	r.e.real = resolver
	began := time.Now()
	_, _, err := r.e.Dial(t.Context(), config.App{Path: "/bin/app"}, "ads.example", 443)
	if err == nil || !strings.Contains(err.Error(), "No ads") || time.Since(began) > 3*time.Second {
		t.Fatalf("%v after %v", err, time.Since(began))
	}
	if _, _, err := r.e.Dial(t.Context(), config.App{Device: "phone"}, "plain.example", 443); err == nil {
		t.Fatal("for another device")
	}
	for _, own := range []string{"198.18.0.1", "192.168.1.1"} {
		if c, _, err := r.e.Dial(t.Context(), config.App{}, own, 53); err == nil {
			c.Close()
			t.Fatalf("%s: Snake's own", own)
		}
	}
	if _, _, err := r.e.Dial(t.Context(), config.App{}, "nowhere.example", 443); err == nil {
		t.Fatal("no address")
	}
	c, _, err := r.e.Dial(t.Context(), config.App{}, "plain.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if b, _ := io.ReadAll(c); string(b) != "direct:198.51.100.20:443" {
		t.Fatalf("%q", b)
	}
}

// A site that a redirect: rule leads elsewhere is asked for under the name of
// the other one, if the policy's list has it.
func TestSentAgainRedirected(t *testing.T) {
	r, m := mitmRig(t)
	r.e.real = resolver
	r.w.dns["old.example"] = []string{"198.51.100.1"}
	app, hub := config.App{Path: "/bin/app"}, &m.Hub
	hub.SetContent(true)
	hub.After(0)
	x := inspect.Begin(inspect.Options{Hub: hub, App: app, Host: "old.example"})
	req, _ := http.NewRequest("GET", "https://old.example/a", nil)
	x.Request(req, "old.example")
	x.Finish(nil)
	d, err := hub.Draft(hub.After(0).Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{{"*"}, nil} {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "Moved", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"redirect:old.example;to:video.example"}, MITM: list}}
		r.e.Set(decide.New(c, nil), r.e.tunnels)
		if err := m.Configure(config.MITM{On: true}, c.Intercepts()); err != nil {
			t.Fatal(err)
		}
		for range 2 { // the second time it is known
			id, err := m.Send(d, r.e, nil)
			if err != nil {
				t.Fatal(err)
			}
			var ev inspect.Event
			for end := time.Now().Add(10 * time.Second); !ev.Done && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				ev, _ = hub.Event(id)
			}
			if list != nil && (ev.Status != 200 || ev.RespBody != "tokyo" || ev.Host != "old.example") {
				t.Errorf("%+v", ev)
			}
			if list == nil && (ev.Status != 0 || !strings.Contains(ev.Error, "certificate")) {
				t.Errorf("not on the list: %+v", ev)
			}
		}
	}
}

// A request that was held goes the way the policies say when it is let go,
// not when its connection began.
func TestHeldGoesTheNewWay(t *testing.T) {
	t.Run("looked up", func(t *testing.T) { heldGoesTheNewWay(t, true, false) })
	// Its name is known from its own hello alone, when names in hellos begin
	// to count. Nobody is asked about it before the policy refuses it.
	t.Run("sniffed later", func(t *testing.T) { heldGoesTheNewWay(t, false, true) })
}

func heldGoesTheNewWay(t *testing.T, looked, sniff bool) {
	r, m := mitmRigWith(t, false)
	r.e.real = resolver
	if looked {
		r.lookup(t, "video.example")
	}
	hub := &m.Hub
	hub.SetContent(true)
	hub.After(0)
	if err := hub.Hold([]string{"*"}, ""); err != nil {
		t.Fatal(err)
	}
	id := r.heldGet(t, hub)
	conf := config.Default()
	conf.SniffSNI = sniff
	conf.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	conf.Policies = []config.Policy{{ID: 1, Name: "Video", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}}}
	if err := conf.Validate(); err != nil {
		t.Fatal(err)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.asked = nil
	r.w.mu.Unlock()
	r.e.Set(decide.New(conf, nil), map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo"}})
	since := newest(r.e)
	if err := hub.LetGo(id, inspect.Answer{}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(9 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if ev, _ := hub.Event(id); ev.Done {
			if ev.Status != 0 || ev.Error == "" {
				t.Fatalf("it went out: %+v", ev)
			}
			// Decided before anything was sent, by the name.
			if !strings.Contains(ev.Error, "tokyo") {
				t.Errorf("not refused at once: %q", ev.Error)
			}
			if rec := last(t, r.e, since, secure); rec.Name != "video.example" || rec.Via == "direct" {
				t.Errorf("%+v", rec)
			}
			r.w.mu.Lock()
			defer r.w.mu.Unlock()
			if len(r.w.asked) != 0 {
				t.Errorf("asked %q", r.w.asked)
			}
			return
		} else if time.Now().After(end) {
			t.Fatalf("%+v", ev)
		}
	}
}

// heldGet opens a page of video.example, which waits. Its number.
func (r *rig) heldGet(t *testing.T, hub *inspect.Hub) uint64 {
	t.Helper()
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	s := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	io.WriteString(s, "GET /held HTTP/1.1\r\nHost: video.example\r\n\r\n")
	var id uint64
	for end := time.Now().Add(5 * time.Second); id == 0; time.Sleep(time.Millisecond) {
		if l := hub.After(0).Events; len(l) == 1 && l[0].Held == inspect.HeldWaiting {
			id = l[0].ID
		} else if time.Now().After(end) {
			t.Fatalf("%+v", l)
		}
	}
	return id
}

// One that was decided by the name it said itself goes the same way again,
// though Snake's own connection hides that name.
func TestHeldAfterSniffing(t *testing.T) {
	r, m := mitmRig(t)
	r.e.real = resolver
	conf := config.Default()
	conf.SniffSNI = true
	conf.Tunnels = []config.Tunnel{{ID: "tokyo", Type: config.TypeWireGuard, Enabled: true}}
	conf.Policies = []config.Policy{{ID: 1, Name: "Video", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}}}
	if err := conf.Validate(); err != nil {
		t.Fatal(err)
	}
	r.e.Set(decide.New(conf, nil), map[string]Tunnel{"tokyo": &fakeTunnel{w: r.w, id: "tokyo", dns: []netip.Addr{netip.MustParseAddr("10.64.0.1")}}})
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := append([]byte{0, 64, 0xfe, 0x0d, 0, 60, 1, 0, 0x20, 0, 32}, key.PublicKey().Bytes()...)
	keys = append(keys, "\x00\x04\x00\x01\x00\x01\x20\x0dfront.example\x00\x00"...)
	r.w.ech = map[string][]byte{"video.example": keys}
	r.w.keys = []tls.EncryptedClientHelloKey{{Config: keys[2:], PrivateKey: key.Bytes()}}
	hub := &m.Hub
	hub.SetContent(true)
	hub.After(0)
	if err := hub.Hold([]string{"*"}, ""); err != nil {
		t.Fatal(err)
	}
	id := r.heldGet(t, hub)
	if err := hub.LetGo(id, inspect.Answer{}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(9 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if ev, _ := hub.Event(id); ev.Done {
			if ev.RespBody != "tokyo" {
				t.Fatalf("%+v", ev)
			}
			return
		} else if time.Now().After(end) {
			t.Fatalf("%+v", ev)
		}
	}
}
