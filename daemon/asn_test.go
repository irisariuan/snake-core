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

	"github.com/irisariuan/snake-core/config"
)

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
	d, err := Start(path, newWatchSys(), t.Logf)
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
	ready.Store(1)
	// Failures wait longer each time; a new network tries at once.
	d.asn.again()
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
	o, err := NewOffline(path)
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
