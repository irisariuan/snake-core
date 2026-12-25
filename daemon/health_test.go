package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"golang.org/x/net/dns/dnsmessage"
)

// exitTunnel leads to an internet of one web server, one resolver and
// something that listens at port 443.
type exitTunnel struct {
	loopTunnel
	web, dns, tls string
	late          time.Duration // before it answers

	mu     sync.Mutex
	silent bool
	dialed []string
}

func (e *exitTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	e.mu.Lock()
	silent := e.silent
	e.dialed = append(e.dialed, network+" "+address)
	e.mu.Unlock()
	if silent {
		return nil, context.DeadlineExceeded
	}
	time.Sleep(e.late)
	_, port, _ := net.SplitHostPort(address)
	return e.loopTunnel.DialContext(ctx, network, map[string]string{"80": e.web, "53": e.dns, "443": e.tls}[port])
}

func (e *exitTunnel) Has(a netip.Addr) bool { return a.Is4() }

func (e *exitTunnel) setSilent(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.silent = on
}

// newExit is a tunnel that comes out where answer says.
func newExit(t *testing.T, answer func() string) *exitTunnel {
	t.Helper()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "country.example" || r.Header.Get("User-Agent") != "snake" {
			http.Error(w, "who?", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, answer())
	}))
	t.Cleanup(web.Close)
	tls, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tls.Close() })
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := dns.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
			h := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}
			switch q.Type {
			case dnsmessage.TypeA:
				r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}})
			case dnsmessage.TypeAAAA:
				r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()}})
			}
			if out, err := r.Pack(); err == nil {
				dns.WriteTo(out, from)
			}
		}
	}()
	old := countryURL
	countryURL = "http://country.example/json"
	t.Cleanup(func() { countryURL = old })
	return &exitTunnel{web: web.Listener.Addr().String(), dns: dns.LocalAddr().String(), tls: tls.Addr().String()}
}

func healthConfig() *config.Config {
	cfg := config.Default()
	cfg.Tunnels = []config.Tunnel{{ID: "a", Type: config.TypeWireGuard, Enabled: true}, {ID: "b", Type: config.TypeWireGuard, Enabled: true}, {ID: "c", Type: config.TypeWireGuard, Enabled: true}}
	return cfg
}

func TestCheckTunnel(t *testing.T) {
	cfg := healthConfig()
	d, call := controlDaemon(t, cfg)
	exit := newExit(t, func() string { return `{"ip":"203.0.113.9","city":"X","country":"jp"}` })
	d.tunnels["a"] = exit

	code, body := call("POST", "/v1/tunnels/a/check", "")
	var h TunnelHealth
	if err := json.Unmarshal([]byte(body), &h); err != nil || code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if !h.OK || h.Down || h.Error != "" || h.ExitIP != "203.0.113.9" || h.Country != "JP" || h.CountryError != "" || h.Checked.IsZero() {
		t.Fatalf("health: %s", body)
	}
	// Everything went through the tunnel, the lookup too, and to
	// addresses it carries.
	want := []string{"tcp 1.1.1.1:443", "udp 1.1.1.1:53", "tcp 192.0.2.80:80"}
	for _, w := range want {
		if !strings.Contains(strings.Join(exit.dialed, "\n"), w) {
			t.Errorf("not dialled: %s (%v)", w, exit.dialed)
		}
	}
	if _, body := call("GET", "/v1/status", ""); !strings.Contains(body, `"country":"JP"`) || !strings.Contains(body, `"features":["country"`) {
		t.Errorf("status without the health: %s", body)
	}

	if code, body := call("POST", "/v1/tunnels/b/check", ""); code != http.StatusConflict {
		t.Errorf("a tunnel that does not run: %d %s", code, body)
	}
	if code, body := call("POST", "/v1/tunnels/zz/check", ""); code != http.StatusNotFound {
		t.Errorf("an unknown tunnel: %d %s", code, body)
	}
}

func TestCheckDownAndBack(t *testing.T) {
	d, _ := controlDaemon(t, healthConfig())
	exit := newExit(t, func() string { return `{"ip":"203.0.113.9","country":"JP"}` })
	d.tunnels["a"] = exit
	check := func() TunnelHealth {
		t.Helper()
		h, err := d.CheckTunnel(context.Background(), "a")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	check()
	exit.setSilent(true)
	for i := 1; i <= healthFails; i++ {
		h := check()
		if last := i == healthFails; h.OK == last || h.Down != last || h.Error == "" || h.Country != "JP" {
			t.Fatalf("miss %d: %+v", i, h)
		}
	}
	d.mu.Lock()
	d.recheckLocked(true) // another network
	down := d.health["a"].Down
	d.mu.Unlock()
	if down {
		t.Error("still down on another network")
	}
	exit.setSilent(false)
	if h := check(); !h.OK || h.Down || h.Error != "" {
		t.Errorf("back: %+v", h)
	}

	// A check that was given up, or of a tunnel opened anew meanwhile,
	// says nothing about the tunnel.
	exit.setSilent(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if h := d.check(ctx, "a", exit, true, true); h.Error != "" {
		t.Errorf("given up: %+v", h)
	}
	d.mu.Lock()
	d.tunnels["a"] = &exitTunnel{}
	d.mu.Unlock()
	d.check(context.Background(), "a", exit, true, true)
	d.mu.Lock()
	defer d.mu.Unlock()
	if h := d.healthOfLocked("a", d.tunnels["a"]); !h.Checked.IsZero() {
		t.Errorf("another tunnel: %+v", h)
	}
}

// A tunnel that leads to its server's own network alone is not down, so it
// keeps its place before one that leads to the internet.
func TestNotCheckable(t *testing.T) {
	d, _ := controlDaemon(t, healthConfig())
	inside, dead := &insideTunnel{}, &exitTunnel{}
	dead.setSilent(true)
	d.tunnels["a"], d.tunnels["b"] = inside, dead
	for range healthFails + 1 {
		if h, err := d.CheckTunnel(context.Background(), "a"); err != nil || h.OK || h.Down || h.Error == "" {
			t.Fatalf("%+v %v", h, err)
		}
		// Dials, but nothing out there answers and never did.
		if h, err := d.CheckTunnel(context.Background(), "b"); err != nil || h.OK || h.Down || h.Error == "" {
			t.Fatalf("%+v %v", h, err)
		}
	}
	if len(inside.dialed) != 0 {
		t.Errorf("dialled: %v", inside.dialed)
	}
}

type insideTunnel struct{ exitTunnel }

func (*insideTunnel) Has(a netip.Addr) bool { return a.IsPrivate() }

// Checks of one tunnel at the same time are one check.
func TestChecksAtOnce(t *testing.T) {
	d, _ := controlDaemon(t, healthConfig())
	slow := &slowTunnel{gate: make(chan struct{})}
	d.tunnels["a"] = slow
	d.health = map[string]healthOf{"a": {slow, TunnelHealth{OK: true, answered: true}}}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { d.CheckTunnel(context.Background(), "a") })
	}
	for slow.asked.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(slow.gate)
	wg.Wait()
	if h := d.health["a"]; h.fails != 1 || h.Down {
		t.Errorf("five at once: %+v", h.TunnelHealth)
	}
	if len(d.checks) != 0 {
		t.Errorf("left: %v", d.checks)
	}
}

type slowTunnel struct {
	loopTunnel
	gate  chan struct{}
	asked atomic.Int32
}

func (s *slowTunnel) DialContext(context.Context, string, string) (net.Conn, error) {
	s.asked.Add(1)
	<-s.gate
	return nil, errors.New("refused")
}

func TestCountryNotSaid(t *testing.T) {
	answer := ""
	exit := newExit(t, func() string { return answer })
	for _, answer = range []string{``, `{}`, `{"ip":"203.0.113.9"}`, `{"ip":"x","country":"JP"}`, `{"ip":"203.0.113.9","country":"Japan"}`, `<html>`} {
		if ip, cc, err := tunnelCountry(context.Background(), exit); err == nil {
			t.Errorf("%q: %s %s", answer, ip, cc)
		}
	}
}

func TestHealthNeeds(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{
		{ID: 1, Name: "one", Enabled: true, Tunnels: []string{"a"}, AllTraffic: true},
		{ID: 2, Name: "off", Tunnels: []string{"a", "b"}, AllTraffic: true},
	}
	if n := healthNeeds(cfg, ""); len(n) != 0 {
		t.Errorf("nothing to choose, yet checked: %v", n)
	}
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 3, Name: "two", Enabled: true, Tunnels: []string{"a", "b"}, AllTraffic: true})
	if n := healthNeeds(cfg, ""); len(n) != 2 || n["a"].countries != nil || n["b"].countries != nil {
		t.Errorf("two tunnels: %v", n)
	}
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 4, Name: "jp", Enabled: true, Tunnels: []string{"c"}, Country: "JP", AllTraffic: true})
	if n := healthNeeds(cfg, ""); len(n) != 3 || n["a"].countries != nil || len(n["c"].countries) != 1 {
		t.Errorf("a country: %v", n)
	}
	cfg.Policies[2].Action, cfg.Policies[3].Action = config.ActionBlock, config.ActionDirect
	if n := healthNeeds(cfg, ""); len(n) != 0 {
		t.Errorf("no tunnel is used: %v", n)
	}
}

func TestHealthDue(t *testing.T) {
	now := time.Now()
	jp := healthNeed{countries: []string{"JP"}}
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for _, c := range []struct {
		name           string
		h              TunnelHealth
		n              healthNeed
		u              engine.Use
		probe, country bool
	}{
		{name: "first", h: TunnelHealth{}, probe: true},
		{name: "first, country", n: jp, probe: true, country: true},
		{name: "fresh", h: TunnelHealth{OK: true, Checked: ago(5 * time.Second)}, u: engine.Use{Last: now, Any: now}},
		{name: "old and used", h: TunnelHealth{OK: true, Checked: ago(time.Minute)}, u: engine.Use{Last: now, Any: now}, probe: true},
		{name: "old and idle", h: TunnelHealth{OK: true, Checked: ago(time.Hour)}, u: engine.Use{Last: ago(2 * time.Hour), Any: now}},
		{name: "a connection failed", h: TunnelHealth{OK: true, Checked: ago(5 * time.Second)}, u: engine.Use{Last: now, Failed: now, Any: now}, probe: true},
		{name: "one miss", h: TunnelHealth{fails: 1, Checked: ago(5 * time.Second)}, probe: true},
		{name: "down", h: TunnelHealth{fails: 3, Down: true, Checked: ago(5 * time.Second)}, u: engine.Use{Any: now}},
		{name: "down long", h: TunnelHealth{fails: 3, Down: true, Checked: ago(2 * time.Minute)}, u: engine.Use{Any: now}, probe: true},
		{name: "down, nothing used", h: TunnelHealth{fails: 3, Down: true, Checked: ago(time.Hour)}, u: engine.Use{Any: ago(2 * time.Hour)}},
		{name: "another network", h: TunnelHealth{OK: true, stale: true, Checked: ago(time.Second)}, probe: true},
		{name: "country known", h: TunnelHealth{OK: true, Checked: ago(time.Second), Country: "JP", asked: ago(time.Minute)}, n: jp, u: engine.Use{Last: now, Any: now}},
		{name: "country old", h: TunnelHealth{OK: true, Checked: ago(time.Second), Country: "JP", asked: ago(time.Hour)}, n: jp, u: engine.Use{Last: now, Any: now}, country: true},
		{name: "country failed", h: TunnelHealth{OK: true, Checked: ago(time.Second), asked: ago(2 * time.Minute), CountryError: "x"}, n: jp, u: engine.Use{Any: now}, country: true},
		{name: "country failed, nothing used", h: TunnelHealth{OK: true, Checked: ago(time.Hour), asked: ago(time.Hour), CountryError: "x"}, n: jp, u: engine.Use{Any: ago(2 * time.Hour)}},
		{name: "country old, not used", h: TunnelHealth{OK: true, Checked: ago(time.Hour), Country: "JP", asked: ago(time.Hour)}, n: jp, u: engine.Use{Any: now}},
		// Left out for its country, so never used itself.
		{name: "wrong country old", h: TunnelHealth{OK: true, Checked: ago(time.Hour), Country: "DE", asked: ago(time.Hour)}, n: jp, u: engine.Use{Any: now}, country: true},
		{name: "wrong country fresh", h: TunnelHealth{OK: true, Checked: ago(time.Minute), Country: "DE", asked: ago(time.Minute)}, n: jp, u: engine.Use{Any: now}},
		{name: "wrong country, nothing used", h: TunnelHealth{OK: true, Checked: ago(time.Hour), Country: "DE", asked: ago(time.Hour)}, n: jp, u: engine.Use{Any: ago(2 * time.Hour)}},
		{name: "down, country never known", h: TunnelHealth{fails: 3, Down: true, Error: "x", Checked: ago(5 * time.Second)}, n: jp, u: engine.Use{Any: now}},
		{name: "never answered", h: TunnelHealth{fails: 5, Error: "x", Checked: ago(5 * time.Second)}, u: engine.Use{Last: now, Any: now}},
	} {
		if p, cc := c.h.due(c.n, c.u, now); p != c.probe || cc != c.country {
			t.Errorf("%s: %v %v", c.name, p, cc)
		}
	}
}

// WatchHealth checks what the policies need, and nothing while paused or
// without a network.
func TestCheckDue(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "jp", Enabled: true, Tunnels: []string{"a"}, Country: "jp", AllTraffic: true}}
	d, _ := controlDaemon(t, cfg)
	if cfg.Policies[0].Country != "JP" {
		t.Fatalf("country: %q", cfg.Policies[0].Country)
	}
	exit, other := newExit(t, func() string { return `{"ip":"203.0.113.9","country":"DE"}` }), &exitTunnel{}
	d.tunnels["a"], d.tunnels["b"] = exit, other
	d.waiting = map[string]time.Time{"a": {}}
	if d.checkDue(context.Background()) {
		t.Error("to be looked at again soon, though it waits for a network")
	}
	d.waiting["a"] = time.Now().Add(time.Minute)
	if !d.checkDue(context.Background()) {
		t.Error("not to be looked at again soon, though it is connecting")
	}
	d.offline = true
	delete(d.waiting, "a")
	d.checkDue(context.Background())
	if len(exit.dialed) != 0 {
		t.Fatalf("checked while connecting or offline: %v", exit.dialed)
	}
	d.offline = false
	d.checkDue(context.Background())
	if h := d.health["a"]; !h.OK || h.Country != "DE" {
		t.Fatalf("health: %+v", h)
	}
	n := len(exit.dialed)
	d.checkDue(context.Background())
	if len(exit.dialed) != n || len(other.dialed) != 0 {
		t.Errorf("checked again, or a tunnel no policy asks about: %v %v", exit.dialed[n:], other.dialed)
	}
	if got := ways(d, "", nil)[1]; got != "Not tunnelled: no tunnel comes out in JP" {
		t.Errorf("way: %q", got)
	}
	cfg.Policies[0].KillSwitch = config.Ptr(true)
	if got := ways(d, "", nil)[1]; got != "Blocked: no tunnel comes out in JP" {
		t.Errorf("way with a kill switch: %q", got)
	}
}

// The policy's only tunnel is left out for its country, so nothing uses any
// tunnel: what the policy wants has it asked again all the same.
func TestWrongCountryIsAskedAgain(t *testing.T) {
	cfg := healthConfig()
	cfg.Policies = []config.Policy{{ID: 1, Name: "jp", Enabled: true, Tunnels: []string{"a"}, Country: "JP", CIDRs: []string{"203.0.113.0/24"}, KillSwitch: config.Ptr(true)}}
	d, _ := controlDaemon(t, cfg)
	country := "DE"
	exit := newExit(t, func() string { return `{"ip":"203.0.113.9","country":"` + country + `"}` })
	d.tunnels["a"] = exit
	d.eng.Set(decide.New(cfg, nil), map[string]engine.Tunnel{"a": exit})
	connect := func() error {
		c, err := d.eng.DialOwn(context.Background(), netip.AddrPort{}, "203.0.113.7", 443)
		if err == nil {
			c.Close()
		}
		return err
	}
	later := func() {
		d.mu.Lock()
		h := d.health["a"]
		h.asked, h.Checked = h.asked.Add(-countryEvery), h.Checked.Add(-countryEvery)
		d.health["a"] = h
		d.mu.Unlock()
	}
	d.checkDue(context.Background())
	country = "JP"
	later()
	n := len(exit.dialed)
	d.checkDue(context.Background())
	if len(exit.dialed) != n {
		t.Fatalf("asked though nothing was wanted: %v", exit.dialed[n:])
	}
	if err := connect(); err == nil || !strings.Contains(err.Error(), "comes out in DE") {
		t.Fatalf("connection: %v", err)
	}
	d.checkDue(context.Background())
	if h := d.health["a"]; h.Country != "JP" {
		t.Fatalf("not asked again: %+v", h.TunnelHealth)
	}
	if err := connect(); err != nil {
		t.Errorf("connection after: %v", err)
	}
}

func TestWaysByHealth(t *testing.T) {
	d := &Daemon{cfg: healthConfig(), tunnels: map[string]running{"a": &exitTunnel{}, "b": &exitTunnel{}, "c": &exitTunnel{}}}
	set := func(id string, h TunnelHealth) {
		if d.health == nil {
			d.health = map[string]healthOf{}
		}
		d.health[id] = healthOf{d.tunnels[id], h}
	}
	set("a", TunnelHealth{Down: true, Country: "JP"})
	set("b", TunnelHealth{Country: "DE"})
	all := []string{"a", "b", "c"}
	for _, c := range []struct{ via, country, first, want string }{
		{"", "", "", "b c a"}, {"a", "", "", "a b c"}, {"", "JP", "", "c a"}, {"b", "JP", "", "b c a"},
		{"", "", "c", "c b a"}, {"", "", "a", "b c a"}, {"b", "", "c", "b c a"}, {"c", "", "b", "c b a"}, {"", "JP", "b", "c a"},
	} {
		if got := strings.Join(d.byHealthLocked(all, c.via, c.country, c.first), " "); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestCheckOffline(t *testing.T) {
	if _, err := (&Offline{}).CheckTunnel(context.Background(), "a"); !errors.Is(err, ErrNotUsed) {
		t.Errorf("offline: %v", err)
	}
}

// Without a kill switch, a policy's encrypted lookups go out unencrypted
// only when its tunnel is known not to work: so it is checked.
func TestHealthNeedsForEncryptedLookups(t *testing.T) {
	cfg := healthConfig()
	leak := config.Leak{DNSServer: "9.9.9.9", DNSProtocol: config.DNSOverTLS}
	cfg.Policies = []config.Policy{{ID: 1, Name: "p", Enabled: true, Tunnels: []string{"a"}, Leak: leak, AllTraffic: true}}
	if n := healthNeeds(cfg, ""); len(n) != 1 {
		t.Errorf("not checked: %v", n)
	}
	cfg.Policies[0].KillSwitch = config.Ptr(true)
	if n := healthNeeds(cfg, ""); len(n) != 0 {
		t.Errorf("checked for nothing: %v", n)
	}
	cfg.Policies[0].KillSwitch = nil
	cfg.Routers = []config.Router{{Key: "k", Name: "Home", Tunnel: "b"}}
	cfg.Policies[0].Action, cfg.Policies[0].Via = config.ActionVia, "k"
	if n := healthNeeds(cfg, ""); len(n) != 2 {
		t.Errorf("the router's tunnel: %v", n)
	}
}
