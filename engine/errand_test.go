package engine

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/reach"
)

// What an extension asks for goes the way that the policies say, is listed
// under its name, and is told to no extension.
func TestErrand(t *testing.T) {
	was := public
	defer func() { public = was }()
	r, m := mitmRig(t)
	r.e.real = resolver
	var asked atomic.Int32
	r.e.SetExtensions(func(string, extension.Connection) (extension.Verdict, error) {
		asked.Add(1)
		return extension.Verdict{}, nil
	})
	get := func(url string) (extension.Arrival, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		return reach.New(r.e.Errand, m.Roots)(ctx, extension.Order{Name: "lists", URL: url, Method: "GET", Most: 1000, Allowed: func(string) bool { return true }})
	}
	// The addresses of the rig are nobody's.
	if a, err := get("https://video.example/a"); err == nil || !strings.Contains(err.Error(), "your own network") {
		t.Fatalf("%+v %v", a, err)
	}
	public = func(netip.Addr) bool { return true }
	since := newest(r.e)
	a, err := get("https://video.example/a")
	if err != nil || *a.Body != "tokyo" {
		t.Fatalf("%+v %v", a, err)
	}
	if rec := last(t, r.e, since, secure); rec.Via != "tokyo" || rec.App.ID != "extension:lists" || rec.Name != "video.example" || rec.Intercepted {
		t.Fatalf("%+v", rec)
	}
	if a, err = get("https://plain.example/"); err != nil || *a.Body != "direct" {
		t.Fatalf("%+v %v", a, err)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if a, err := get("https://video.example/a"); err == nil {
		t.Fatalf("the kill switch: %+v", a)
	}

	// One that would say yes counts as failed for its own requests: the more
	// protected of both ways. With onfail=block nothing goes out.
	r.w.mu.Lock()
	r.w.down["tokyo"] = false
	r.w.mu.Unlock()
	for rule, want := range map[string]string{"extension:lists": "tokyo", "extension[onfail=block]:lists": "", "redirect:plain.example;to:video.example": ""} {
		c := config.Default()
		c.Policies = []config.Policy{{ID: 1, Name: "X", Enabled: true, KillSwitch: config.Ptr(true), Tunnels: []string{"tokyo"}, Domains: []string{rule}}}
		r.e.Set(decide.New(c, nil), r.e.tunnels)
		a, err := get("https://plain.example/")
		if want == "" && err == nil || want != "" && (err != nil || *a.Body != want) {
			t.Errorf("%s: %+v %v", rule, a, err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("extensions were asked %d times", n)
	}
}
