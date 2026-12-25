package engine

import (
	"bufio"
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
