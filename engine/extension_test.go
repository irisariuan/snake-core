package engine

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/shared/extension"
)

// asker stands for the extensions of the settings.
type asker struct {
	mu   sync.Mutex
	seen []extension.Connection
	says func(name string, c extension.Connection) (extension.Verdict, error)
}

func (a *asker) ask(name string, c extension.Connection) (extension.Verdict, error) {
	a.mu.Lock()
	a.seen = append(a.seen, c)
	a.mu.Unlock()
	return a.says(name, c)
}

func (a *asker) took() []extension.Connection {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.seen
	a.seen = nil
	return s
}

func extensionRig(t *testing.T, says func(string, extension.Connection) (extension.Verdict, error), rules ...string) (*rig, *asker) {
	r := newRig(t, []config.Policy{{ID: 1, Name: "asks", Enabled: true, Tunnels: []string{"tokyo"}, Domains: rules}})
	r.w.dns["work.example"] = []string{"192.0.2.80"}
	r.w.dns["play.example"] = []string{"192.0.2.81"}
	a := &asker{says: says}
	r.e.SetExtensions(a.ask)
	return r, a
}

// The connection and the lookup before it go where the extension says, and it
// is asked once about each.
func TestExtensionDecides(t *testing.T) {
	r, a := extensionRig(t, func(name string, c extension.Connection) (extension.Verdict, error) {
		return extension.Verdict{Yes: name == "Mine" && slices.Contains(c.Names, "work.example")}, nil
	}, "extension:Mine")
	r.lookup(t, "work.example")
	for _, c := range a.took() {
		if !c.Lookup || c.Address != "" || c.Port != 443 || c.Protocol != "tcp" || !slices.Equal(c.Names, []string{"work.example"}) {
			t.Errorf("asked about the lookup: %+v", c)
		}
	}
	for _, q := range asked(r) {
		if q != "tokyo work.example" {
			t.Errorf("the lookup went out as %q", q)
		}
	}
	if got, err := r.get(t, "192.0.2.80:8443"); err != nil || got != "tokyo:192.0.2.80:8443" {
		t.Errorf("%q %v", got, err)
	}
	seen := a.took()
	if len(seen) != 1 || seen[0].Lookup || seen[0].Address != "192.0.2.80" || seen[0].Port != 8443 || seen[0].Protocol != "tcp" {
		t.Errorf("asked %+v", seen)
	}
	r.lookup(t, "play.example")
	if got, err := r.get(t, "192.0.2.81:8443"); err != nil || got != "direct:192.0.2.81:8443" {
		t.Errorf("%q %v", got, err)
	}
}

// Without an answer neither the connection nor its lookup leaves the tunnel.
func TestExtensionFailed(t *testing.T) {
	r, _ := extensionRig(t, func(string, extension.Connection) (extension.Verdict, error) {
		return extension.Verdict{}, errors.New("broken")
	}, "extension:mine")
	since := newest(r.e)
	r.lookup(t, "work.example")
	for _, q := range asked(r) {
		if q != "tokyo work.example" {
			t.Errorf("the lookup went out as %q", q)
		}
	}
	if got, err := r.get(t, "192.0.2.80:8443"); err != nil || got != "tokyo:192.0.2.80:8443" {
		t.Errorf("%q %v", got, err)
	}
	if rec := last(t, r.e, since, "192.0.2.80:8443"); rec.Verdict.Unanswered != "extension:mine" {
		t.Errorf("%+v", rec.Verdict)
	}
	r.e.SetExtensions(nil)
	if got, err := r.get(t, "192.0.2.80:8443"); err != nil || got != "tokyo:192.0.2.80:8443" {
		t.Errorf("nobody to ask: %q %v", got, err)
	}
}

// An extension that takes its time holds up its own connections only.
func TestExtensionSlow(t *testing.T) {
	in, go1 := make(chan bool, 1), make(chan bool)
	r, _ := extensionRig(t, func(_ string, c extension.Connection) (extension.Verdict, error) {
		in <- true
		<-go1
		return extension.Verdict{}, nil
	}, "!play.example", "extension:mine")
	slow := make(chan bool)
	go func() {
		defer close(slow)
		r.e.plan(decide.Flow{Names: []string{"work.example"}, Dst: netip.MustParseAddr("192.0.2.80"), Network: "tcp", Port: 443})
	}()
	<-in
	free := make(chan bool)
	go func() {
		defer close(free)
		r.e.plan(decide.Flow{Names: []string{"play.example"}, Dst: netip.MustParseAddr("192.0.2.81"), Network: "tcp", Port: 443})
		r.e.SetWaiting(nil) // needs the lock to itself
	}()
	select {
	case <-free:
	case <-time.After(5 * time.Second):
		t.Error("the engine waits for the extension")
	}
	close(go1)
	<-slow
}

// Answers of before a change are not used after it.
func TestExtensionForget(t *testing.T) {
	yes := true
	var during func()
	r, a := extensionRig(t, func(string, extension.Connection) (extension.Verdict, error) {
		v := extension.Verdict{Yes: yes}
		if during != nil {
			during()
		}
		return v, nil
	}, "extension:mine")
	f := decide.Flow{Names: []string{"work.example"}, Dst: netip.MustParseAddr("192.0.2.80"), Network: "tcp", Port: 443}
	on := func() bool { return r.e.plan(f).v.Matched }
	if !on() || !on() || len(a.took()) != 1 {
		t.Error("asked again at once")
	}
	yes = false
	r.e.ForgetExtensions()
	if on() {
		t.Error("the old answer counts")
	}
	yes = true
	r.e.ForgetExtensions()
	during = func() { during = nil; yes = false; r.e.ForgetExtensions() }
	on()
	if on() {
		t.Error("an answer from before the change was kept")
	}
}

func BenchmarkPlanWithExtension(b *testing.B) {
	for _, rule := range []string{"other.example", "extension:mine"} {
		b.Run(rule, func(b *testing.B) {
			c := config.Default()
			c.Policies = []config.Policy{{ID: 1, Name: "asks", Enabled: true, Action: config.ActionDirect, Domains: []string{rule}}}
			if err := c.Validate(); err != nil {
				b.Fatal(err)
			}
			e := New(&world{})
			e.Set(decide.New(c, nil), nil)
			e.SetExtensions(func(string, extension.Connection) (extension.Verdict, error) {
				return extension.Verdict{Yes: true}, nil
			})
			f := decide.Flow{Names: []string{"work.example"}, Dst: netip.MustParseAddr("192.0.2.80"), Network: "tcp", Port: 443}
			for b.Loop() {
				e.planOr(f, true)
			}
		})
	}
}

// Without an answer nothing goes out more openly than a no would send it.
func TestExtensionFailedNotWorseThanNo(t *testing.T) {
	policy := func(id int, action string, tunnel string, rules ...string) config.Policy {
		p := config.Policy{ID: id, Name: "p" + tunnel + action, Enabled: true, Action: action, Domains: rules}
		if tunnel != "" {
			p.Tunnels = []string{tunnel}
		}
		return p
	}
	const site = "work.example"
	for name, tc := range map[string]struct {
		pols        []config.Policy
		other       string
		down        bool // the tunnel of the policy that asks
		lookup, via string
	}{
		"a direct policy and OtherDNS":     {[]config.Policy{policy(1, config.ActionDirect, "", "extension:x")}, "nyc", false, "nyc", "direct"},
		"its tunnel is down":               {[]config.Policy{policy(1, "", "tokyo", "extension:x"), policy(2, "", "nyc", site)}, "", true, "nyc", "nyc"},
		"its tunnel is up":                 {[]config.Policy{policy(1, "", "tokyo", "extension:x"), policy(2, "", "nyc", site)}, "", false, "tokyo", "tokyo"},
		"its tunnel is down, then blocked": {[]config.Policy{policy(1, "", "tokyo", "extension:x"), policy(2, config.ActionBlock, "", site)}, "nyc", true, "nyc", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, tc.pols, func(c *config.Config) { c.OtherDNS = tc.other })
			r.w.dns[site] = []string{"192.0.2.80"}
			if tc.down {
				r.e.mu.Lock()
				delete(r.e.tunnels, "tokyo")
				r.e.mu.Unlock()
			}
			r.lookup(t, site)
			for _, q := range asked(r) {
				if q != tc.lookup+" "+site {
					t.Errorf("the lookup went out as %q", q)
				}
			}
			got, err := r.get(t, "192.0.2.80:8443")
			if want := tc.via + ":192.0.2.80:8443"; tc.via != "" && got != want || tc.via == "" && err == nil {
				t.Errorf("%q %v", got, err)
			}
		})
	}
}

// The same for a call, which its app's policy takes when no policy takes its
// address.
func TestExtensionFailedCall(t *testing.T) {
	on := true
	r := newRig(t, []config.Policy{
		{ID: 1, Name: "asks", Enabled: true, Action: config.ActionDirect, Domains: []string{"extension:x"}},
		{ID: 2, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, KillSwitch: &on, Domains: []string{"meet.example"}, Leak: config.Leak{WebRTC: &on}},
	})
	if f := (decide.Flow{Dst: netip.MustParseAddr("203.0.113.9"), Network: "udp", Port: 5000}); !r.e.free(f) {
		t.Error("the call goes directly by the policy that asked in vain")
	}
}
