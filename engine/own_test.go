package engine

import (
	"context"
	"io"
	"net/netip"
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/config"
)

// A connection of the helper's own, and the lookup before it, go where
// the policies for every app send them, and never around a kill switch.
func TestDialOwn(t *testing.T) {
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "one app", Enabled: true, Action: config.ActionBlock, Apps: []string{"name:curl"}},
		{ID: 2, Name: "blocked", Enabled: true, Action: config.ActionBlock, Domains: []string{"ads.example"}},
		{ID: 3, Name: "plain", Enabled: true, Action: config.ActionDirect, Domains: []string{"plain.example"}},
		{ID: 4, Name: "rest", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: config.Ptr(true), AllTraffic: true},
	})
	r.e.SetResolvers([]netip.Addr{netip.MustParseAddr("198.18.0.2")}, func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.1")} })
	get := func(host string) (string, error) {
		c, err := r.e.DialOwn(context.Background(), host, 443)
		if err != nil {
			return "", err
		}
		defer c.Close()
		b, err := io.ReadAll(c)
		return string(b), err
	}
	for host, want := range map[string]string{
		"video.example": "tokyo:203.0.113.10:443",
		"plain.example": "direct:198.51.100.20:443",
		"203.0.113.9":   "tokyo:203.0.113.9:443",
	} {
		if got, err := get(host); err != nil || got != want {
			t.Errorf("%s: %q %v", host, got, err)
		}
	}
	if got, err := get("ads.example"); err == nil {
		t.Errorf("blocked name reached: %q", got)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	asked := slices.Clone(r.w.asked)
	r.w.asked = nil
	r.w.mu.Unlock()
	if !slices.Contains(asked, "tokyo video.example") || slices.Contains(asked, "direct video.example") {
		t.Errorf("lookups: %v", asked)
	}
	if got, err := get("203.0.113.9"); err == nil {
		t.Errorf("around the kill switch: %q", got)
	}
	if got, err := get("video.example"); err == nil {
		t.Errorf("around the kill switch: %q", got)
	}
	r.w.mu.Lock()
	defer r.w.mu.Unlock()
	if len(r.w.asked) != 0 {
		t.Errorf("asked around the kill switch: %v", r.w.asked)
	}
}
