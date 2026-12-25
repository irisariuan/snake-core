package engine

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
)

// Requests to video.example that a rewrite: line leads to plain.example go the
// way of video.example's policy, whatever way plain.example has itself.
func TestRewriteElsewhere(t *testing.T) {
	r, m := mitmRig(t)
	r.e.real = resolver
	line := "rewrite:video.example/v1;to:plain.example/v2"
	set := func(ps ...config.Policy) {
		t.Helper()
		c := config.Default()
		for i := range ps {
			ps[i].ID, ps[i].Enabled = i+1, true
		}
		c.Policies = ps
		r.e.Set(decide.New(c, nil), r.e.tunnels)
		if err := m.Configure(everywhere{On: true, Sites: []string{"*", line}}.with(nil)); err != nil {
			t.Fatal(err)
		}
	}
	// get is the way that the answer came, or "" with why.
	get := func(path string) (via, why string) {
		t.Helper()
		since := newest(r.e)
		c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		s := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		io.WriteString(s, "GET "+path+" HTTP/1.1\r\nHost: video.example\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(s), nil)
		if err != nil {
			r.e.rmu.Lock()
			defer r.e.rmu.Unlock()
			for _, rec := range r.e.recs {
				if rec.seq > since && !rec.Intercepted {
					why += rec.Error + "|" + rec.Verdict.PolicyName + "|" + rec.Via + "\n"
				}
			}
			return "", why
		}
		b, _ := io.ReadAll(res.Body)
		return string(b), ""
	}
	video := config.Policy{Name: "Video", KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}}
	set(video)
	r.lookup(t, "video.example")
	if via, why := get("/v1/a"); via != "tokyo" {
		t.Fatalf("by %q: %s", via, why)
	}
	r.e.rmu.Lock()
	if !slices.ContainsFunc(r.e.recs, func(x Record) bool {
		return x.Dst == secure && x.Verdict.Redirect == "plain.example" && x.Via == "tokyo" && x.Verdict.PolicyName == "Video"
	}) {
		t.Errorf("records %+v", r.e.recs)
	}
	r.e.rmu.Unlock()
	if a := asked(r); !slices.Contains(a, "tokyo plain.example") || slices.Contains(a, "direct plain.example") {
		t.Errorf("asked %v", a)
	}
	// What blocks the other site counts, by its name and by its address.
	for _, rule := range []string{"plain.example", "drop:cidr:198.51.100.0/24"} {
		set(video, config.Policy{Name: "No plain", Action: config.ActionBlock, Domains: []string{rule}})
		if via, why := get("/v1/a"); via != "" || !strings.Contains(why, "No plain") && !strings.Contains(why, "is refused") {
			t.Errorf("%s: by %q: %s", rule, via, why)
		}
		if via, _ := get("/v2"); via != "tokyo" {
			t.Errorf("%s: the site itself: %q", rule, via)
		}
	}
	// Also by what it is an alias of, known from the lookup or kept from it.
	r.w.mu.Lock()
	r.w.dns["carrier.example"] = []string{"198.51.100.77"}
	r.w.dnsVia = map[string][]string{"tokyo plain.example": {"carrier.example"}}
	r.w.mu.Unlock()
	r.e.led = ledCache{}
	for range 2 {
		set(video, config.Policy{Name: "No carrier", Action: config.ActionBlock, Domains: []string{"carrier.example"}})
		if via, why := get("/v1/a"); via != "" || !strings.Contains(why, "is refused") {
			t.Errorf("alias: by %q: %s", via, why)
		}
	}
	r.w.mu.Lock()
	r.w.dnsVia = nil
	r.w.mu.Unlock()
	r.e.led = ledCache{}
	// Sent again, it goes the same way.
	set(video)
	m.Hub.SetContent(true)
	m.Hub.After(0)
	if via, why := get("/v1/a"); via != "tokyo" {
		t.Fatalf("by %q: %s", via, why)
	}
	var id uint64
	for _, e := range m.Hub.After(0).Events {
		id = max(id, e.ID)
	}
	for range 2 { // the second time what was sent again
		d, err := m.Hub.Draft(id)
		if err != nil || d.URL != "https://plain.example/v2/a" {
			t.Fatal(d.URL, err)
		}
		if id, err = m.Send(d, r.e, nil); err != nil {
			t.Fatal(err)
		}
		e, _ := m.Hub.Event(id)
		for i := 0; !e.Done && i < 500; i++ {
			time.Sleep(10 * time.Millisecond)
			e, _ = m.Hub.Event(id)
		}
		if e.RespBody != "tokyo" {
			t.Errorf("sent again: %q %s", e.RespBody, e.Error)
		}
	}
	// A tunnel that does not work, without a kill switch: the other site's own
	// way, which may have one.
	loose, plain := video, config.Policy{Name: "Plain", KillSwitch: config.Ptr(true), Tunnels: []string{"nyc"}, Domains: []string{"plain.example"}}
	loose.KillSwitch = config.Ptr(false)
	down := func(is bool, names ...string) {
		r.w.mu.Lock()
		for _, n := range names {
			r.w.down[n] = is
		}
		r.w.mu.Unlock()
		r.e.led = ledCache{}
	}
	down(true, "tokyo")
	set(loose, plain)
	if via, why := get("/v1/a"); via != "nyc" {
		t.Errorf("without tokyo: by %q: %s", via, why)
	}
	down(true, "nyc")
	set(loose, plain)
	if via, why := get("/v1/a"); via != "" {
		t.Errorf("without both: by %q: %s", via, why)
	}
	set(loose)
	if via, why := get("/v1/a"); via != "direct" {
		t.Errorf("no kill switch at all: by %q: %s", via, why)
	}
	down(false, "tokyo", "nyc")
	// An extension that fails for the first site may have wanted its tunnel,
	// whatever it says about the other one.
	r.e.SetExtensions(func(_ string, c extension.Connection) (extension.Verdict, error) {
		if slices.Contains(c.Names, "video.example") {
			return extension.Verdict{}, errors.New("broken")
		}
		return extension.Verdict{}, nil
	})
	for _, p := range []config.Policy{asking("tokyo"), killing(asking("tokyo"))} {
		n := len(asked(r))
		set(p)
		if via, why := get("/v1/a"); via != "tokyo" {
			t.Errorf("extension: by %q: %s", via, why)
		}
		if a := asked(r)[n:]; slices.Contains(a, "direct plain.example") {
			t.Errorf("extension: asked %v", a)
		}
		r.e.led = ledCache{}
	}
	r.e.SetExtensions(nil)
	// Without a tunnel for the first site, the other one's own way.
	set(config.Policy{Name: "Plain", KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"plain.example"}})
	if via, why := get("/v1/a"); via != "tokyo" {
		t.Errorf("by %q: %s", via, why)
	}
	set(config.Policy{Name: "Direct", Action: config.ActionDirect, Domains: []string{"video.example"}}, config.Policy{Name: "Plain", KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{"plain.example"}})
	if via, why := get("/v1/a"); via != "tokyo" {
		t.Errorf("by %q: %s", via, why)
	}
	set()
	if via, why := get("/v1/a"); via != "direct" {
		t.Errorf("by %q: %s", via, why)
	}
	// Never to this device itself.
	line = "rewrite:video.example/v1;to:198.18.0.1"
	set(video)
	if via, _ := get("/v1/a"); via != "" {
		t.Errorf("to itself: %q", via)
	}
}

// The kill switch holds for the lookup and the connection.
func TestRewriteElsewhereKillSwitch(t *testing.T) {
	r, m := mitmRig(t)
	r.e.real = resolver
	if err := m.Configure(everywhere{On: true, Sites: []string{"*", "rewrite:video.example/v1;to:plain.example/v2"}}.with(nil)); err != nil {
		t.Fatal(err)
	}
	r.lookup(t, "video.example")
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	s := tls.Client(c, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err := s.Handshake(); err != nil {
		t.Fatal(err)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.onDial = func() { t.Error("went out directly") }
	r.w.mu.Unlock()
	io.WriteString(s, "GET /v1/a HTTP/1.1\r\nHost: video.example\r\n\r\n")
	if res, err := http.ReadResponse(bufio.NewReader(s), nil); err == nil {
		b, _ := io.ReadAll(res.Body)
		t.Errorf("answered %q", b)
	}
	if a := asked(r); slices.Contains(a, "direct plain.example") {
		t.Errorf("asked %v", a)
	}
}

// Where the site's own connection would not go out directly, its requests do
// not either, whatever has changed since that was opened.
func TestRewriteElsewhereStays(t *testing.T) {
	video := func(kill bool) config.Policy {
		return config.Policy{ID: 1, Enabled: true, Name: "Video", KillSwitch: config.Ptr(kill), Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}}
	}
	waits := func(r *rig) { r.e.SetWaiting(map[string]time.Time{"tokyo": {}}) }
	for name, c := range map[string]struct {
		policies []config.Policy
		fails    bool // the extension, for video.example
		then     func(*rig)
		home     bool // the site's connection began at the router H
		want     string
	}{
		"left home": {policies: func() []config.Policy {
			p := video(true)
			p.AtRouters = map[string]config.Place{"H": {Action: config.ActionDirect}}
			return []config.Policy{p}
		}(), home: true, then: func(r *rig) {
			r.e.AwaitHome()
			time.AfterFunc(200*time.Millisecond, func() { r.e.SetHome("", nil) })
		}, want: "tokyo"},
		"no kill switch": {policies: []config.Policy{video(false)}, want: "direct"},
		"on its way":     {policies: []config.Policy{video(false)}, then: waits},
		"extension":      {policies: []config.Policy{asking("tokyo")}, fails: true},
		"extension, tunnel gone": {policies: []config.Policy{asking("tokyo")}, fails: true, then: func(r *rig) {
			conf := config.Default()
			conf.Policies = []config.Policy{asking("tokyo")}
			r.e.Set(decide.New(conf, nil), map[string]Tunnel{})
		}},
		"extension, another tunnel": {policies: func() []config.Policy {
			below := video(false)
			below.ID = 2
			return []config.Policy{asking("nyc"), below}
		}(), fails: true},
		"extension, kill switch": {policies: []config.Policy{killing(asking("tokyo"))}, fails: true},
		"extension, on its way":  {policies: []config.Policy{asking("tokyo")}, fails: true, then: waits},
		"extension, loose below": {policies: func() []config.Policy {
			below := video(false)
			below.ID = 2
			return []config.Policy{killing(asking("tokyo")), below}
		}(), fails: true},
		"ready in the meantime": {policies: []config.Policy{video(false)}, then: func(r *rig) {
			waits(r)
			r.e.HoldTimeout = 300 * time.Millisecond
			time.AfterFunc(320*time.Millisecond, func() { r.e.SetWaiting(nil) })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r, m := mitmRig(t)
			r.e.real = resolver
			r.e.HoldTimeout = 100 * time.Millisecond
			r.e.SetExtensions(func(_ string, x extension.Connection) (extension.Verdict, error) {
				if c.fails && slices.Contains(x.Names, "video.example") {
					return extension.Verdict{}, errors.New("broken")
				}
				return extension.Verdict{}, nil
			})
			conf := config.Default()
			conf.Policies = c.policies
			r.e.Set(decide.New(conf, nil), r.e.tunnels)
			if c.home {
				r.e.SetHome("H", nil)
			}
			if err := m.Configure(everywhere{On: true, Sites: []string{"*", "rewrite:video.example/v1;to:plain.example/v2"}}.with(nil)); err != nil {
				t.Fatal(err)
			}
			r.lookup(t, "video.example")
			conn, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(secure))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			s := tls.Client(conn, &tls.Config{ServerName: "video.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			if err := s.Handshake(); err != nil {
				t.Fatal(err)
			}
			if !c.home {
				breaks(r, "tokyo")
			}
			if c.then != nil {
				c.then(r)
			}
			io.WriteString(s, "GET /v1/a HTTP/1.1\r\nHost: video.example\r\n\r\n")
			got := ""
			if res, err := http.ReadResponse(bufio.NewReader(s), nil); err == nil {
				b, _ := io.ReadAll(res.Body)
				got = string(b)
			}
			if got != c.want {
				t.Errorf("by %q, want %q", got, c.want)
			}
			if a := asked(r); c.want != "direct" && slices.Contains(a, "direct plain.example") {
				t.Errorf("asked %v", a)
			}
		})
	}
}
