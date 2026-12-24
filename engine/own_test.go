package engine

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"

	"golang.org/x/net/dns/dnsmessage"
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
	get := func(host string) (string, error) {
		c, err := r.e.DialOwn(context.Background(), netip.MustParseAddrPort("192.168.1.1:53"), host, 443)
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

// Nobody is asked any more once the one who asked has gone.
func TestAskOwnEnds(t *testing.T) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "all", Enabled: true, KillSwitch: config.Ptr(false), Tunnels: []string{"tokyo", "nyc"}, Domains: []string{"x.example"}}})
	asked := make(chan string, 9)
	r.e.Set(r.e.dec, map[string]Tunnel{"tokyo": silent{asked, "tokyo"}, "nyc": silent{asked, "nyc"}})
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("x.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	resp, rec := r.e.AskOwn(ctx, netip.MustParseAddrPort("192.0.2.1:53"), "udp", b)
	if d := time.Since(start); resp != nil || d > 3*time.Second || len(asked) != 1 || rec.Via != "" {
		t.Errorf("%v, %v, %d asked, %+v", resp, d, len(asked), rec)
	}
}

// silent is a tunnel that takes a question and never answers.
type silent struct {
	asked chan string
	id    string
}

func (s silent) DialContext(context.Context, string, string) (net.Conn, error) {
	s.asked <- s.id
	c, far := net.Pipe()
	go io.Copy(io.Discard, far)
	return c, nil
}
func (silent) Has(netip.Addr) bool { return true }
func (silent) DNS() []netip.Addr   { return nil }
