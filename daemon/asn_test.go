package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
)

// resolverSys does not depend on the test computer's own resolver.
type resolverSys struct{ *watchSys }

func (resolverSys) Resolvers() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.1")} }

// The lists of asn: rules are downloaded, used and kept, and what is
// missing is said until it is there.
func TestASNLists(t *testing.T) {
	old := asnRetry
	asnRetry = 50 * time.Millisecond
	defer func() { asnRetry = old }()
	var asked, ready atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if ready.Load() == 0 {
			http.Error(w, "later", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Query().Get("resource") != "AS64500" {
			t.Errorf("asked for %s", r.URL)
		}
		fmt.Fprint(w, `{"data":{"prefixes":[{"prefix":"198.51.100.0/24"},{"prefix":"0.0.0.0/0"},{"prefix":"x"}]}}`)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "client.json")
	cfg := config.Default()
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Start(path, resolverSys{newWatchSys()}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.asn.url = srv.URL + "/?resource=AS%d"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.WatchASN(ctx) }()
	defer func() { cancel(); <-done }()

	cfg = config.Default()
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Action: config.ActionBlock, ASNs: []int{64500}}}
	if err := d.SetConfig(cfg); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %v", what, d.Status().Unsupported)
			}
		}
	}
	in, out := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.7")
	wait("the failure is not said", func() bool {
		u := strings.Join(d.Status().Unsupported, "\n")
		return strings.Contains(u, "not applied until") && strings.Contains(u, "asn:64500 could not be downloaded: AS64500: HTTP 503")
	})
	// A new network does not have what RIPEstat refused asked again.
	wait("few tries", func() bool { return asked.Load() >= 4 })
	for range 20 {
		d.asn.again()
		time.Sleep(5 * time.Millisecond)
	}
	if n := asked.Load(); n > 6 {
		t.Errorf("asked %d times", n)
	}
	ready.Store(1)
	wait("not downloaded", func() bool { return len(d.Status().Unsupported) == 0 })
	n := asked.Load()
	if v, _ := d.Test(config.App{}, "", in); v.Rule != "asn:64500" {
		t.Errorf("%+v", v)
	}
	if v, _ := d.Test(config.App{}, "", out); v.Matched {
		t.Errorf("%+v", v)
	}
	// A fresh list is not asked for again.
	d.asn.again()
	time.Sleep(100 * time.Millisecond)
	if m := asked.Load(); m != n {
		t.Errorf("asked %d more times", m-n)
	}
	// It is there without the network, at the next start and offline.
	o, err := NewOffline(path, NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := o.Test(config.App{}, "", in); v.Rule != "asn:64500" || len(o.Status().Unsupported) != 0 {
		t.Errorf("offline: %+v %v", v, o.Status().Unsupported)
	}
	again := asnLists{dir: asnDir(path)}
	if again.due(64500, time.Now()) {
		t.Error("due again after a restart")
	}
}

// A download that reached nobody is tried again on another network.
func TestASNAgain(t *testing.T) {
	l := asnLists{dir: t.TempDir(), url: "http://127.0.0.1:1/%d"}
	if ok, err := l.download(64500, http.DefaultClient); ok || err == nil {
		t.Fatal("downloaded from nowhere")
	}
	if l.due(64500, time.Now()) {
		t.Error("no wait")
	}
	l.again()
	if !l.due(64500, time.Now()) {
		t.Error("not tried on the new network")
	}
	if _, err := l.download(64500, http.DefaultClient); err != nil {
		t.Errorf("said twice: %v", err)
	}
}

type listSys struct {
	fakeSys
	list []netip.Addr
}

func (s listSys) Resolvers() []netip.Addr { return s.list }

// winSys has the adapter's own resolver address, and knows no real one.
type winSys struct{ fakeSys }

func (winSys) RealResolver(a netip.AddrPort) netip.AddrPort { return a }

func TestOwnResolver(t *testing.T) {
	ips := func(s ...string) (out []netip.Addr) {
		for _, a := range s {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	for _, tc := range []struct {
		want string
		sys  platform.System
	}{
		{"192.0.2.1:53", listSys{list: ips("fe80::1%wlan0", "192.0.2.1")}},
		{"[fe80::1%wlan0]:53", listSys{list: ips("127.0.0.1", "fe80::1%wlan0")}},
		// Never the system's own lookup: it can leave past the capture.
		{"none", listSys{}},
		{"none", listSys{list: ips("127.0.0.1")}},
	} {
		d := &Daemon{sys: tc.sys}
		server, err := d.ownResolver()
		got := server.String()
		if err != nil {
			got = "none"
		}
		if got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.sys, got, tc.want)
		}
	}
	if server, err := (&Daemon{sys: winSys{}}).ownResolver(); err == nil {
		t.Errorf("no real resolver known: %v", server)
	}
}
