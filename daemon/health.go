package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
)

// Health: whether anything answers through a tunnel, how fast, and in
// which country its connections come out, as on the router.
//
// A check costs a little data and, on a phone, battery, and tells a
// server on the internet the tunnel's address. So a tunnel is only
// checked by itself while a policy needs to know: one with several
// tunnels to choose from, or with a country to come out in; and then only
// when it was used since the last check. The app can ask for a check of
// any tunnel (CheckTunnel). Every check goes through the tunnel or
// nowhere.

// Timing (shorter in tests).
var (
	// healthTick is how often it is looked whether a check is due.
	healthTick = 10 * time.Second
	// healthSoon is the same while a tunnel is about to connect, whose
	// first check should not wait long.
	healthSoon = time.Second
	// healthEvery is how long a check of a tunnel that is used counts.
	healthEvery = 30 * time.Second
	// healthCompare is the same for one that is not used but may be the
	// faster one.
	healthCompare = 2 * time.Minute
	// healthDown is how often a tunnel that is down is tried again:
	// nothing uses it, so nothing else would find out that it is back.
	healthDown = time.Minute
	// countryEvery is how long a country counts; countryRetry how soon
	// a lookup that failed is tried again.
	countryEvery = 10 * time.Minute
	countryRetry = time.Minute
	// probeWait is how long one server gets to answer.
	probeWait = 4 * time.Second
	// countryWait is for the whole question about the country.
	countryWait = 15 * time.Second
)

// healthFails is how many checks in a row fail before a tunnel counts as
// down, if it answered one before.
const healthFails = 3

// probeTargets are asked in turn, as on the router: public resolvers,
// which always answer.
var probeTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

// countryURL answers with the address and country it is asked from, as on
// the router.
var countryURL = "https://ipinfo.io/json"

// TunnelHealth is what the checks of a tunnel found, for the app.
type TunnelHealth struct {
	Checked time.Time `json:"checked"`
	// OK: something answered lately. Error is why the last try got no
	// answer; one or two misses in a row do not make a tunnel bad.
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Down: so many tries in a row got none that the policies' other
	// tunnels go first.
	Down bool `json:"down,omitempty"`
	// RTTMs is how long an answer takes, smoothed.
	RTTMs float64 `json:"rtt_ms,omitempty"`
	// ExitIP and Country are how the internet sees the tunnel's
	// connections; Country is a code of two letters. Asked only when a
	// policy or the app wants to know.
	ExitIP       string `json:"exit_ip,omitempty"`
	Country      string `json:"country,omitempty"`
	CountryError string `json:"country_error,omitempty"`

	// Mbps is how fast a download through it was, measured only while a
	// policy chooses by that (speed.go), and SpeedChecked when it was last
	// tried. SpeedError is why the last try failed; Mbps is then an older one.
	Mbps         float64   `json:"mbps,omitempty"`
	SpeedChecked time.Time `json:"speed_checked,omitzero"`
	SpeedError   string    `json:"speed_error,omitempty"`

	fails    int
	answered bool      // to a check, ever
	asked    time.Time // when the country was last asked for
	stale    bool      // the network changed since
	speedOld bool      // the same, since the speed was measured
}

// healthOf is the health of the tunnel that was open then.
type healthOf struct {
	of running
	TunnelHealth
}

// observe takes one check's outcome.
func (h *TunnelHealth) observe(rtt time.Duration, err error) {
	h.Checked, h.stale = time.Now(), false
	if errors.Is(err, errNotCheckable) {
		h.fails, h.Error, h.OK, h.Down = 0, err.Error(), false, false
		return
	}
	if err != nil {
		h.fails++
		h.Error = err.Error()
		// One that never answered may lead to its server's own network
		// alone, and be fine.
		h.Down = h.answered && h.fails >= healthFails
		h.OK = h.OK && h.fails < healthFails
		return
	}
	h.fails, h.Error, h.OK, h.Down, h.answered = 0, "", true, false, true
	ms := float64(rtt.Microseconds()) / 1000
	if h.RTTMs == 0 {
		h.RTTMs = ms
	} else {
		h.RTTMs += 0.3 * (ms - h.RTTMs)
	}
}

// healthNeed is what the policies need to know about a tunnel: whether it
// answers, and whether it comes out in one of these countries.
type healthNeed struct {
	countries []string
	// compare: how fast it is decides whether it is used, so it must be
	// known while it is not.
	compare bool
	// speeds are the policies whose choice its download speed decides too.
	speeds []speedNeed
}

// speedNeed is a policy that chooses by speed.
type speedNeed struct {
	tunnels []string
	country string
}

// healthNeeds are the tunnels to check, by id: those of the policies that
// run and have several, want a country, or may do their encrypted lookups
// unencrypted once no tunnel works.
func healthNeeds(cfg *config.Config, at string) map[string]healthNeed {
	prof, _ := cfg.ProfileAt(at)
	out := map[string]healthNeed{}
	for _, p := range cfg.Policies {
		if !cfg.On(p, prof) {
			continue
		}
		p = cfg.EffectiveIn(p, prof)
		pl := cfg.PlaceOf(p, at)
		// The tunnel to a router comes first whatever a check says, so
		// only the ones after it count.
		own := pl.Action == config.ActionTunnel || pl.Action == config.ActionVia && p.ViaFallback != config.FallbackBlock
		if !own {
			continue
		}
		lookups := p.Leak.Encrypted().Over != "" && !config.On(p.KillSwitch)
		if lookups && pl.Action == config.ActionVia {
			if r, ok := cfg.SavedRouter(pl.Via); ok && r.Tunnel != "" {
				out[r.Tunnel] = out[r.Tunnel]
			}
		}
		if len(p.Tunnels) < 2 && p.Country == "" && !lookups {
			continue
		}
		for _, id := range p.Tunnels {
			n := out[id]
			if p.Country != "" {
				n.countries = append(n.countries, p.Country)
			}
			n.compare = n.compare || len(p.Tunnels) > 1 && p.Measured()
			if len(p.Tunnels) > 1 && p.MeasuresSpeed() {
				n.speeds = append(n.speeds, speedNeed{p.Tunnels, p.Country})
			}
			out[id] = n
		}
	}
	return out
}

// due says whether a tunnel is to be checked now, and its country asked.
func (h *TunnelHealth) due(n healthNeed, u engine.Use, now time.Time) (probe, country bool) {
	used := u.Last.After(h.Checked)
	switch since := now.Sub(h.Checked); {
	case h.Checked.IsZero(), h.stale:
		probe = true
	case h.fails >= healthFails:
		// Maybe nothing uses it, so ask while the others are used.
		probe = since >= healthDown && u.Any.After(h.Checked)
	case h.fails > 0:
		probe = true
	default:
		probe = u.Failed.After(h.Checked) || used && since >= healthEvery ||
			n.compare && since >= healthCompare && u.Any.After(h.Checked)
	}
	// Nothing says the country through a tunnel that does not answer.
	if len(n.countries) > 0 && (probe || h.Error == "") {
		switch since := now.Sub(h.asked); {
		case h.asked.IsZero():
			country = true
		case h.CountryError != "":
			country = since >= countryRetry && u.Any.After(h.asked)
		case slices.Contains(n.countries, h.Country):
			country = since >= countryEvery && u.Last.After(h.asked)
		default:
			// Its policies leave it out, so nothing uses it: ask while
			// the others are used, as the answer may have been wrong.
			country = since >= countryEvery && u.Any.After(h.asked)
		}
	}
	return probe, country
}

// WatchHealth checks the tunnels the policies need to know about until
// ctx ends.
func (d *Daemon) WatchHealth(ctx context.Context) {
	for {
		wait := healthTick
		if d.checkDue(ctx) {
			wait = healthSoon
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-d.healthKick:
			t.Stop()
		}
	}
}

// kickHealth has WatchHealth look now: tunnels opened, or the network or
// the settings changed.
func (d *Daemon) kickHealth() {
	select {
	case d.healthKick <- struct{}{}:
	default:
	}
}

// checkDue checks the tunnels that are due. soon: one is about to connect
// and will be then.
func (d *Daemon) checkDue(ctx context.Context) (soon bool) {
	type job struct {
		id             string
		tun            running
		probe, country bool
	}
	var jobs []job
	_, paused := d.eng.Paused()
	at := d.eng.At()
	d.mu.Lock()
	if !d.closed && !d.offline && !paused {
		now := time.Now()
		needs := healthNeeds(d.cfg, at)
		d.testSpeedsLocked(ctx, needs)
		for id, n := range needs {
			tun, ok := d.tunnels[id]
			if !ok {
				continue
			}
			if until, ok := d.waiting[id]; ok && (until.IsZero() || now.Before(until)) && !d.connectedLocked(id) {
				soon = soon || !until.IsZero() // it opened a moment ago
				continue
			}
			h := d.healthOfLocked(id, tun)
			if probe, country := h.due(n, d.eng.TunnelUse(id), now); probe || country {
				jobs = append(jobs, job{id, tun, probe, country})
			}
		}
	}
	d.mu.Unlock()
	done := make(chan struct{}, len(jobs))
	for _, j := range jobs {
		go func() {
			d.check(ctx, j.id, j.tun, j.probe, j.country)
			done <- struct{}{}
		}()
	}
	for range jobs {
		<-done
	}
	return soon
}

// connectedLocked: the tunnel's server answered already. d.mu is held.
func (d *Daemon) connectedLocked(id string) bool {
	_, _, seen := d.tunnels[id].counters()
	return !seen.IsZero()
}

func (d *Daemon) healthOfLocked(id string, tun running) TunnelHealth {
	if h, ok := d.health[id]; ok && h.of == tun {
		return h.TunnelHealth
	}
	return TunnelHealth{}
}

// healthCheck is a check on its way.
type healthCheck struct {
	of      running
	country bool
	done    chan struct{}
	// found is what it found; ok false when it was given up. Read after
	// done.
	found TunnelHealth
	ok    bool
}

// check looks at one tunnel, through it, and keeps what it found. One
// that is being checked already is not checked twice at the same time: one
// moment without an answer is one miss.
func (d *Daemon) check(ctx context.Context, id string, tun running, probe, country bool) TunnelHealth {
	c := &healthCheck{of: tun, country: country, done: make(chan struct{})}
	d.mu.Lock()
	for {
		was := d.checks[id]
		if was == nil || was.of != tun {
			break
		}
		d.mu.Unlock()
		select {
		case <-was.done:
		case <-ctx.Done():
			d.mu.Lock()
			defer d.mu.Unlock()
			return d.healthOfLocked(id, tun)
		}
		if was.ok && (was.country || !country) {
			return was.found
		}
		d.mu.Lock()
	}
	if d.checks == nil {
		d.checks = map[string]*healthCheck{}
	}
	d.checks[id] = c
	d.mu.Unlock()
	c.found = d.checkNow(ctx, id, tun, probe, country)
	c.ok = ctx.Err() == nil
	d.mu.Lock()
	if d.checks[id] == c {
		delete(d.checks, id)
	}
	d.mu.Unlock()
	close(c.done)
	return c.found
}

func (d *Daemon) checkNow(ctx context.Context, id string, tun running, probe, country bool) TunnelHealth {
	var rtt time.Duration
	var err error
	if probe {
		rtt, err = probeTunnel(ctx, tun)
	}
	var ip, cc string
	var cerr error
	if country && err == nil {
		ip, cc, cerr = tunnelCountry(ctx, tun)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.healthOfLocked(id, tun)
	if ctx.Err() != nil || d.closed || d.tunnels[id] != tun {
		return h // not the tunnel's fault, or not the tunnel any more
	}
	was := h
	if probe {
		h.observe(rtt, err)
	}
	if country && err == nil {
		h.asked = time.Now()
		if cerr != nil {
			h.CountryError = cerr.Error()
		} else {
			h.ExitIP, h.Country, h.CountryError = ip, cc, ""
		}
	}
	if d.health == nil {
		d.health = map[string]healthOf{}
	}
	d.health[id] = healthOf{tun, h}
	switch {
	case h.Down && !was.Down:
		d.logf("tunnel %s: nothing answers through it: %s", id, h.Error)
	case was.Down && !h.Down:
		d.logf("tunnel %s: answers again", id)
	}
	if h.Country != was.Country {
		d.logf("tunnel %s: comes out in %s", id, h.Country)
	}
	d.sendHealthLocked()
	return h
}

// sendHealthLocked gives the engine what is known. d.mu is held.
func (d *Daemon) sendHealthLocked() {
	m := map[string]engine.Health{}
	for id, h := range d.health {
		if d.tunnels[id] != h.of {
			delete(d.health, id)
			continue
		}
		m[id] = engine.Health{Of: h.of, Down: h.Down, Dead: h.fails >= healthFails, Country: h.Country}
	}
	d.eng.SetHealth(m, d.picksLocked(time.Now()))
}

// recheckLocked has every tunnel looked at again soon: on another network
// a server may answer that did not, and a new session may come out
// elsewhere. moved: this is another network, so the speeds may differ too.
// d.mu is held.
func (d *Daemon) recheckLocked(moved bool) {
	d.stopSpeedLocked()
	for id, h := range d.health {
		h.fails, h.Down, h.stale, h.asked, h.RTTMs = 0, false, true, time.Time{}, 0
		h.speedOld = h.speedOld || moved // it counts until it is measured here
		d.health[id] = h
	}
	// Another may be the fastest from here. Speeds are still known, so
	// their choice stands, but may be left at once.
	for policy, c := range d.picks {
		if c.by == config.SelectLatency {
			delete(d.picks, policy)
		} else {
			c.since = time.Time{}
			d.picks[policy] = c
		}
	}
	d.sendHealthLocked()
}

// CheckTunnel checks a running tunnel now and asks for its country.
func (d *Daemon) CheckTunnel(ctx context.Context, id string) (TunnelHealth, error) {
	d.mu.Lock()
	tun, ok := d.tunnels[id]
	_, known := d.cfg.Tunnel(id)
	d.mu.Unlock()
	switch {
	case !known:
		return TunnelHealth{}, errNoTunnel
	case !ok:
		return TunnelHealth{}, ErrNotUsed
	}
	return d.check(ctx, id, tun, true, true), nil
}

var errNoTunnel = errors.New("there is no such tunnel")

// CheckTunnel: nothing runs while offline.
func (o *Offline) CheckTunnel(context.Context, string) (TunnelHealth, error) {
	return TunnelHealth{}, ErrNotUsed
}

// errNotCheckable: the tunnel leads to none of the servers a check asks,
// only to a network of its own. That is no fault.
var errNotCheckable = errors.New("the tunnel does not lead to the internet")

// probeTunnel opens a connection through the tunnel and says how long
// that took.
func probeTunnel(ctx context.Context, tun engine.Tunnel) (time.Duration, error) {
	err := errNotCheckable
	for _, to := range probeTargets {
		if !tun.Has(netip.MustParseAddrPort(to).Addr()) {
			continue
		}
		start := time.Now()
		dctx, cancel := context.WithTimeout(ctx, probeWait)
		c, derr := tun.DialContext(dctx, "tcp", to)
		cancel()
		if derr == nil {
			c.Close()
			// Never 0, which means not measured: Windows' clock moves in
			// steps of up to 15 ms.
			return max(time.Since(start), 100*time.Microsecond), nil
		}
		if err = derr; errors.Is(derr, context.DeadlineExceeded) {
			err = fmt.Errorf("no answer within %v", probeWait)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return 0, err
}

// tunnelCountry asks, through the tunnel, where its connections come out.
func tunnelCountry(ctx context.Context, tun engine.Tunnel) (ip, country string, err error) {
	ctx, cancel := context.WithTimeout(ctx, countryWait)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: tunnelDial(tun)}
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, countryURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "snake")
	resp, err := cl.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			err = errors.New("no answer in time")
		}
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("the site that knows the country answered %d", resp.StatusCode)
	}
	var a struct{ IP, Country string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&a); err != nil {
		return "", "", err
	}
	addr, _ := netip.ParseAddr(a.IP)
	country = strings.ToUpper(a.Country)
	if !addr.IsValid() || !config.IsCountry(country) {
		return "", "", errors.New("the site that knows the country did not say it")
	}
	return addr.String(), country, nil
}

// tunnelDial opens connections to a host and port through the tunnel or
// nowhere; the host's name is looked up through it as well.
func tunnelDial(tun engine.Tunnel) func(ctx context.Context, network, addr string) (net.Conn, error) {
	server := tunnelDNS
	if i := slices.IndexFunc(tun.DNS(), tun.Has); i >= 0 {
		server = tun.DNS()[i]
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		c, err := tun.DialContext(ctx, network[:3], netip.AddrPortFrom(server, 53).String())
		if err != nil || !strings.HasPrefix(network, "udp") {
			return c, err
		}
		return datagrams{c}, nil
	}}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips := []netip.Addr{}
		if a, err := netip.ParseAddr(host); err == nil {
			ips = append(ips, a)
		} else if ips, err = r.LookupNetIP(ctx, "ip", host+"."); err != nil {
			return nil, err
		}
		// IPv4 first, as most tunnels carry nothing else.
		slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
		err = errNotCheckable
		for _, a := range ips {
			if a = a.Unmap(); !tun.Has(a) {
				continue
			}
			var c net.Conn
			if c, err = tun.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port)); err == nil {
				return c, nil
			}
		}
		return nil, err
	}
}

// tunnelDNS is asked through a tunnel whose server names no resolver.
var tunnelDNS = netip.MustParseAddr("1.1.1.1")

// datagrams tells net.Resolver that a connection carries datagrams, which
// it only sees by the net.PacketConn methods; it does not call them.
type datagrams struct{ net.Conn }

func (d datagrams) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := d.Read(b)
	return n, d.RemoteAddr(), err
}
func (d datagrams) WriteTo(b []byte, _ net.Addr) (int, error) { return d.Write(b) }
