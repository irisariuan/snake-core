package engine

import (
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// stunRequest is a binding request without attributes.
const stunRequest = "\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl"

func TestIsSTUN(t *testing.T) {
	// The sample request of RFC 5769, 2.1.
	b, err := hex.DecodeString("000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf")
	if err != nil {
		t.Fatal(err)
	}
	if !isSTUN(b) || !isSTUN([]byte(stunRequest)) {
		t.Error("not seen")
	}
	if isSTUN(b[:40]) || isSTUN([]byte("hello, this is no STUN message")) || isSTUN(nil) || isSTUN([]byte("\x80"+stunRequest[1:])) {
		t.Error("seen where there is none")
	}
}

// callRig is a rig with calls on or off for the policy "Video". Flows end
// after idle, if not 0.
func callRig(t *testing.T, on bool, idle time.Duration) *rig {
	t.Helper()
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example", "!cidr:203.0.115.0/24"}, KillSwitch: config.Ptr(true), Leak: config.Leak{WebRTC: &on}},
		{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"198.18.7.0/24"}},
	}, nil)
	if idle != 0 {
		r.e.UDPIdle = idle // before the first flow reads it
	}
	r.lookup(t, "video.example")
	return r
}

// say sends one datagram from a new port and returns the way it went.
func (r *rig) say(t *testing.T, dst, what string) string {
	t.Helper()
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	io.WriteString(c, what)
	b := make([]byte, 2048)
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	via, got, _ := strings.Cut(string(b[:n]), ":")
	if got != what {
		t.Errorf("%s: %q came back", dst, got)
	}
	return via
}

func TestCallsFollowThePolicy(t *testing.T) {
	const peer = "203.0.114.5:50000"
	r := callRig(t, true, 0)
	if via := r.say(t, peer, stunRequest); via != "direct" {
		t.Errorf("before any connection: %s", via)
	}
	if got, _ := r.get(t, "203.0.113.10:443"); !strings.HasPrefix(got, "tokyo:") {
		t.Fatalf("the site: %q", got)
	}
	since := newest(r.e)
	if via := r.say(t, peer, stunRequest); via != "tokyo" {
		t.Errorf("a call: %s", via)
	}
	if rec := last(t, r.e, since, peer); rec.Verdict.PolicyName != "Video" || rec.Verdict.Rule != "leak:webrtc" {
		t.Errorf("record: %+v", rec)
	}
	for dst, want := range map[string]string{
		"203.0.114.5:50001":  "direct", // no call, below
		"192.168.7.7:50000":  "direct", // at home
		"198.18.7.7:50000":   "nyc",    // another policy's
		"203.0.114.99:50000": "tokyo",
		"203.0.115.5:50000":  "direct", // left out by the policy
	} {
		what := stunRequest
		if dst == "203.0.114.5:50001" {
			what = "a game's own protocol"
		}
		if via := r.say(t, dst, what); via != want {
			t.Errorf("%s: %s, want %s", dst, via, want)
		}
	}
	// TURN over TCP.
	if got, _ := r.get(t, "203.0.114.5:3478"); !strings.HasPrefix(got, "tokyo:") {
		t.Errorf("TURN over TCP: %q", got)
	}
	// The policy's kill switch holds for its calls.
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if via := r.say(t, peer, stunRequest); via != "" {
		t.Errorf("without the tunnel: %s", via)
	}

	r = callRig(t, false, 0)
	r.get(t, "203.0.113.10:443")
	if via := r.say(t, peer, stunRequest); via != "direct" {
		t.Errorf("switched off: %s", via)
	}
}

func TestCallsOfAnApp(t *testing.T) {
	var c calls
	policy := func(app config.App) int { // the latest
		if ids := c.policies(app); len(ids) > 0 {
			return ids[0]
		}
		return 0
	}
	v := func(id int) decide.Verdict {
		return decide.Verdict{Policy: id, Action: config.ActionTunnel, WebRTC: true}
	}
	browser, other := config.App{Path: "/usr/bin/browser"}, config.App{Path: "/usr/bin/other"}
	one := c.opened(browser, v(1))
	two := c.opened(browser, v(2))
	if policy(browser) != 2 || policy(other) != 0 || policy(config.App{Device: "phone"}) != 0 {
		t.Error("not by app, the latest first")
	}
	two()
	one()
	k := callApp(browser)
	c.apps[k][2].until = time.Now().Add(-time.Second)
	if policy(browser) != 1 {
		t.Error("the one that ended last does not hold")
	}
	c.apps[k][1].until = time.Now().Add(-time.Second)
	if policy(browser) != 0 {
		t.Error("holds for ever")
	}
	for i := range callAppsMax + 5 {
		c.opened(config.App{ID: strings.Repeat("x", i+1)}, v(1))()
	}
	if c.apps[k] != nil {
		t.Error("the past is kept")
	}
	c.opened(browser, decide.Verdict{Policy: 3, Action: config.ActionDirect, WebRTC: true})()
	if policy(browser) != 0 {
		t.Error("a connection that is not tunnelled counts")
	}
}

func TestFirstDatagram(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		a.Write([]byte("one"))
		a.Write([]byte("two"))
	}()
	first, in := firstDatagram(b, make([]byte, 100))
	if string(first) != "one" {
		t.Errorf("%q", first)
	}
	buf := make([]byte, 100)
	for _, want := range []string{"one", "two"} {
		if n, err := in.Read(buf); string(buf[:n]) != want || err != nil {
			t.Errorf("%q %v, want %q", buf[:n], err, want)
		}
	}
}

// call is a flow to peer from one port. say sends a datagram and returns the
// way it went; again waits until the engine has ended the flow, and makes it
// long after the page closed.
func (r *rig) call(t *testing.T, peer string) (say func(what string) string, again func()) {
	t.Helper()
	c, err := r.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort(peer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	say = func(what string) string {
		t.Helper()
		c.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(c, what)
		b := make([]byte, 2048)
		n, err := c.Read(b)
		if err != nil {
			return ""
		}
		via, _, _ := strings.Cut(string(b[:n]), ":")
		return via
	}
	again = func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			r.e.calls.mu.Lock()
			open := 0
			for _, m := range r.e.calls.apps {
				for _, p := range m {
					open += p.open
					p.until = time.Time{}
				}
			}
			r.e.calls.mu.Unlock()
			if open == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("the flow does not end")
			}
		}
	}
	return say, again
}

// A call goes on in a new flow, which need not begin with STUN: it stays
// with its policy, also when the page is long gone.
func TestCallGoesOn(t *testing.T) {
	const peer, sound = "203.0.114.5:50000", "\x80\x6fsound of a call"
	r := callRig(t, true, 200*time.Millisecond)
	r.get(t, "203.0.113.10:443")
	say, again := r.call(t, peer)
	for _, what := range []string{stunRequest, sound} {
		if via := say(what); via != "tokyo" {
			t.Fatalf("the call: %q", via)
		}
	}
	again()
	if via := say(sound); via != "tokyo" {
		t.Errorf("in a new flow: %q", via)
	}
	again()
	r.w.mu.Lock()
	r.w.down["tokyo"] = true
	r.w.mu.Unlock()
	if via := say(sound); via != "" {
		t.Errorf("without the tunnel: %q", via)
	}
	r.w.mu.Lock()
	r.w.down["tokyo"] = false
	r.w.mu.Unlock()
	if via := say(sound); via != "tokyo" {
		t.Errorf("with the tunnel again: %q", via)
	}
	if via := r.say(t, peer, sound); via != "direct" {
		t.Errorf("another flow to the same address: %q", via)
	}
	again()
	// The policy no longer takes calls.
	conf := config.Default()
	conf.Policies = []config.Policy{{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}}}
	r.e.mu.Lock()
	r.e.dec = decide.New(conf, nil)
	r.e.mu.Unlock()
	if via := say(sound); via != "direct" {
		t.Errorf("switched off: %q", via)
	}
}

// Calls begun or going on while it is being found out whether the network is
// home wait for that, as every connection does: their policy may run only
// there.
func TestCallsWaitForHome(t *testing.T) {
	const peer, sound = "203.0.114.5:50000", "\x80\x6fsound of a call"
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: config.Ptr(true)},
			AtRouters: map[string]config.Place{"home": {Action: config.ActionTunnel}}},
	}, func(c *config.Config) {
		c.Mode = config.ModeConnected
		c.Routers = []config.Router{{Key: "home", Name: "Home"}}
		c.Profiles = []config.Profile{{ID: 1, Name: "Home", Routers: []string{"home"}, Policies: []int{1}}, {ID: 2, Name: "Away", Policies: []int{}}}
		c.DefaultProfile = 2
	})
	r.e.UDPIdle = 200 * time.Millisecond
	// looking is what the helper does when the network changed; the answer
	// comes a moment later.
	looking := func() {
		r.e.SetHome("", nil)
		r.e.AwaitHome()
		time.AfterFunc(150*time.Millisecond, func() { r.e.SetHome("home", nil) })
	}
	r.e.SetHome("home", nil)
	r.lookup(t, "video.example")
	r.get(t, "203.0.113.10:443")
	say, again := r.call(t, peer)
	if via := say(stunRequest); via != "tokyo" {
		t.Fatalf("the call: %q", via)
	}
	looking()
	if via := r.say(t, "203.0.114.6:50000", stunRequest); via != "tokyo" {
		t.Errorf("a new call: %q", via)
	}
	looking()
	if got, _ := r.get(t, "203.0.114.5:3478"); !strings.HasPrefix(got, "tokyo:") {
		t.Errorf("TURN over TCP: %q", got)
	}
	again()
	looking()
	if via := say(sound); via != "tokyo" {
		t.Errorf("a call that goes on: %q", via)
	}
}

// In a pause that leaves the policies with a kill switch alone, their calls
// stay with them, new ones and those that go on, also when the app connected
// through a paused policy since.
func TestCallsInAPauseThatKeepsKillSwitches(t *testing.T) {
	const peer, sound = "203.0.114.5:50000", "\x80\x6fsound of a call"
	r := callRig(t, true, 200*time.Millisecond)
	conf := config.Default()
	conf.Policies = []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, KillSwitch: config.Ptr(true), Leak: config.Leak{WebRTC: config.Ptr(true)}},
		{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"198.18.7.0/24"}, Leak: config.Leak{WebRTC: config.Ptr(true)}},
	}
	r.e.mu.Lock()
	r.e.dec = decide.New(conf, nil)
	r.e.mu.Unlock()
	r.get(t, "203.0.113.10:443")
	say, again := r.call(t, peer)
	if via := say(stunRequest); via != "tokyo" {
		t.Fatalf("the call: %q", via)
	}
	r.get(t, "198.18.7.7:443")
	r.e.SetPause(Pause{On: true, KeepKill: true})
	if via := r.say(t, "203.0.114.6:50000", stunRequest); via != "tokyo" {
		t.Errorf("a new call in the pause: %q", via)
	}
	again()
	if via := say(sound); via != "tokyo" {
		t.Errorf("the call goes on in the pause: %q", via)
	}
	r.e.SetPause(Pause{On: true})
	again()
	if via := say(sound); via != "direct" {
		t.Errorf("everything paused: %q", via)
	}
}

// The app connected through two policies, and the latest one was switched
// off since: its calls go by the other one, not past both.
func TestCallsPastAPolicySwitchedOff(t *testing.T) {
	r := callRig(t, true, 200*time.Millisecond)
	pols := []config.Policy{
		{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, KillSwitch: config.Ptr(true), Leak: config.Leak{WebRTC: config.Ptr(true)}},
		{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{"198.18.7.0/24"}, Leak: config.Leak{WebRTC: config.Ptr(true)}},
	}
	use := func() {
		conf := config.Default()
		conf.Policies = pols
		r.e.mu.Lock()
		r.e.dec = decide.New(conf, nil)
		r.e.mu.Unlock()
	}
	use()
	r.get(t, "203.0.113.10:443")
	r.get(t, "198.18.7.7:443")
	if via := r.say(t, "203.0.114.6:50000", stunRequest); via != "nyc" {
		t.Errorf("the latest: %q", via)
	}
	say, again := r.call(t, "203.0.114.8:50000")
	if via := say(stunRequest); via != "nyc" {
		t.Errorf("the call: %q", via)
	}
	again()
	r.get(t, "203.0.113.10:443")
	pols[1].Tunnels, pols[1].Action = nil, config.ActionDirect
	use()
	if via := r.say(t, "203.0.114.9:50000", stunRequest); via != "tokyo" {
		t.Errorf("the latest goes out directly by now: %q", via)
	}
	pols[1].Enabled = false
	use()
	if via := say("\x80\x6fsound of a call"); via != "tokyo" {
		t.Errorf("a call that goes on, without its policy: %q", via)
	}
	if via := r.say(t, "203.0.114.7:50000", stunRequest); via != "tokyo" {
		t.Errorf("without the latest: %q", via)
	}
}

// A rule added for the name a call began with decides, also when its address
// has lost that name: the call does not go out directly.
func TestCallGoesOnUnderNewRule(t *testing.T) {
	const addr, sound = "198.51.100.66", "\x80\x6fsound of a call" // of ads.example
	on := true
	for name, c := range map[string]struct {
		own, other string // the rule added, to the call's policy or another one
		now        []string
		want       string
	}{
		"none":              {"", "", nil, "tokyo"},
		"own":               {"ads.example", "", nil, "tokyo"},
		"other":             {"", "ads.example", nil, "nyc"},
		"other, name known": {"", "ads.example", []string{"ads.example"}, "nyc"},
		"other, new name":   {"", "ads.example", []string{"new.example"}, "nyc"},
		"drop":              {"", "drop:ads.example", nil, ""},
		"drop, name known":  {"", "drop:ads.example", []string{"ads.example"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			pols := func(own, other string) []config.Policy {
				ps := []config.Policy{
					{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, KillSwitch: &on, Leak: config.Leak{WebRTC: &on}},
					{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{"plain.example"}, Leak: config.Leak{WebRTC: &on}}, // so that again waits for its flows
				}
				if own != "" {
					ps[0].Domains = append(ps[0].Domains, own)
				}
				if other != "" {
					ps[1].Domains = append(ps[1].Domains, other)
				}
				return ps
			}
			r := newRigWith(t, pols("", ""), nil)
			r.e.UDPIdle = 200 * time.Millisecond
			r.lookup(t, "video.example")
			r.lookup(t, "ads.example")
			r.get(t, "203.0.113.10:443")
			say, again := r.call(t, addr+":50000")
			if via := say(stunRequest); via != "tokyo" {
				t.Fatalf("the call: %q", via)
			}
			a := netip.MustParseAddr(addr)
			if len(r.e.names.get(a)) == 0 {
				t.Fatal("the call began without a name")
			}
			again()
			r.e.names.mu.Lock()
			delete(r.e.names.m, a)
			r.e.names.mu.Unlock()
			if c.now != nil {
				r.e.names.add(a, c.now, time.Hour)
			}
			conf := config.Default()
			conf.Policies = pols(c.own, c.other)
			r.e.mu.Lock()
			r.e.dec = decide.New(conf, nil)
			r.e.mu.Unlock()
			// The call stays known while the rule has it, for its next flow.
			for range 2 {
				r.e.calls.mu.Lock()
				for k, f := range r.e.calls.flows {
					f.until = time.Now().Add(time.Minute)
					r.e.calls.flows[k] = f
				}
				r.e.calls.mu.Unlock()
				if via := say(sound); via != c.want {
					t.Errorf("%q, want %q", via, c.want)
				}
				again()
				r.e.calls.mu.Lock()
				for _, f := range r.e.calls.flows {
					if time.Until(f.until) < callFlowLife/2 {
						t.Error("the call is not kept")
					}
				}
				r.e.calls.mu.Unlock()
			}
		})
	}
}

func TestCallFlowsAreBounded(t *testing.T) {
	var c calls
	k := quicFlow{dst: netip.MustParseAddrPort("203.0.114.5:1")}
	for i := range callFlowsMax + 5 {
		k.src = netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(i))
		c.keepFlow(k, callFlow{policy: 7})
	}
	if f, ok := c.flow(k); len(c.flows) > callFlowsMax || !ok || f.policy != 7 {
		t.Errorf("%d flows, the latest: %+v", len(c.flows), f)
	}
	c.flows[k] = callFlow{policy: 7, until: time.Now().Add(-time.Second)}
	if _, ok := c.flow(k); ok {
		t.Error("holds for ever")
	}
}

// A call that goes on stays where it is when a rule has taken its address
// since: the app connected to the same server by a name. A rule that blocks
// the name still counts.
func TestCallGoesOnPastLaterNames(t *testing.T) {
	const addr, sound = "198.51.100.66", "\x80\x6fsound of a call" // of ads.example
	on := true
	for name, c := range map[string]struct {
		own, other string // rules of the call's policy and of another one
		forget     bool   // the name, so that only the session is left
		site, want string
	}{
		"route":                {"video.example", "route:ads.example", false, "nyc", "tokyo"},
		"route, session only":  {"video.example", "route:ads.example", true, "nyc", "tokyo"},
		"plain":                {"video.example", "ads.example", false, "nyc", "tokyo"},
		"left out by its name": {"!ads.example", "video.example", false, "direct", "tokyo"},
		"drop":                 {"video.example", "drop:ads.example", false, "", ""},
		"drop with a session":  {"video.example", "drop[ttl=600]:ads.example", false, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRigWith(t, []config.Policy{
				{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example", c.own}, Leak: config.Leak{WebRTC: &on}},
				{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, Domains: []string{c.other}},
			}, nil)
			r.e.UDPIdle = 200 * time.Millisecond
			r.lookup(t, "video.example")
			r.get(t, "203.0.113.10:443")
			say, again := r.call(t, addr+":50000")
			if via := say(stunRequest); via != "tokyo" {
				t.Fatalf("the call: %q", via)
			}
			r.lookup(t, "ads.example")
			got, _ := r.get(t, addr+":443")
			if via, _, _ := strings.Cut(got, ":"); via != c.site {
				t.Fatalf("the site: %q, want %q", via, c.site)
			}
			if c.forget {
				r.e.names.mu.Lock()
				delete(r.e.names.m, netip.MustParseAddr(addr))
				r.e.names.mu.Unlock()
			}
			for range 2 {
				again()
				if via := say(sound); via != c.want {
					t.Errorf("in a new flow: %q, want %q", via, c.want)
				}
			}
			if c.want == "" {
				return
			}
			// A rule for its address that was added since does count.
			conf := config.Default()
			conf.Policies = []config.Policy{
				{ID: 1, Name: "Video", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{"video.example"}, Leak: config.Leak{WebRTC: &on}},
				{ID: 2, Name: "Net", Enabled: true, Tunnels: []string{"nyc"}, CIDRs: []string{addr + "/32"}},
			}
			again()
			r.e.mu.Lock()
			r.e.dec = decide.New(conf, nil)
			r.e.mu.Unlock()
			if via := say(sound); via != "nyc" {
				t.Errorf("with a rule for the address: %q", via)
			}
		})
	}
}
