package daemon

import (
	"cmp"
	"context"
	"errors"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/snakey"
)

// The path of a policy's connections, or of a tunnel, hop by hop, for the
// apps: which routers and servers they pass, which of them this device skips
// now, and why the others cannot be skipped. The routers and servers are
// asked when an app wants to know (GET /v1/path).

// Path is the answer. The apps show its texts as they are, translated.
type Path struct {
	// Text says how connections go now, in one phrase (PolicyWay.Text for
	// a policy).
	Text string    `json:"text"`
	Hops []PathHop `json:"hops"` // in order, this device not among them
}

// Hop states (PathHop.State).
const (
	HopPassed   = "passed"   // connections pass it
	HopSkipped  = "skipped"  // new ones go past it
	HopStraight = "straight" // this device's own session ends here, past the ones before
)

// PathHop is a router or server on the way.
type PathHop struct {
	// Kind is "router", "server" (snakey), "wireguard" or "openvpn".
	Kind string `json:"kind"`
	Name string `json:"name"`
	// State is one of the Hop states.
	State string `json:"state"`
	// MS is how long this device takes to reach it, 0 if not known: its
	// own session's first hop, and the one it goes straight to.
	MS float64 `json:"ms,omitempty"`
	// Protocol is that session's protocol.
	Protocol string `json:"protocol,omitempty"`
	// CanSkip: it is not skipped, but could be. Notes say what it takes.
	CanSkip bool `json:"can_skip,omitempty"`
	// Notes are sentences about this hop, each for a line of its own.
	Notes []string `json:"notes,omitempty"`
}

// pathWait is how long the routers and servers have to answer.
const pathWait = 10 * time.Second

// Path asks the way of a policy's connections.
func (d *Daemon) Path(ctx context.Context, policy int) (Path, error) {
	ctx, cancel := context.WithTimeout(ctx, pathWait)
	defer cancel()
	ds := d.Directs()
	_, paused := d.eng.Paused()
	d.mu.Lock()
	cfg, at, offline, seen := d.cfg, "", d.offline, d.seen
	if d.home.State == HomeAt {
		at = d.home.Key
	}
	var way PolicyWay
	for _, w := range d.policyWaysLocked(at, paused, ds) {
		if w.ID == policy {
			way = w
		}
	}
	tun := d.tunnels[way.Tunnel]
	d.mu.Unlock()
	p, ok := policyByID(cfg, policy)
	if !ok {
		return Path{}, control.ErrNoPolicy
	}
	out := Path{Text: way.Text, Hops: []PathHop{}}
	switch way.State {
	case WayTunnel:
		if offline {
			break
		}
		t, _ := cfg.Tunnel(way.Tunnel)
		out.Hops = d.tunnelPath(ctx, t, tun)
	case WayRouter, WayServer:
		if offline {
			break
		}
		prof, _ := cfg.ProfileAt(at)
		p = cfg.EffectiveIn(p, prof)
		key, away := at, false
		if pl := cfg.PlaceOf(p, at); pl.Action == config.ActionVia {
			key, away = pl.Via, true
		}
		pl := cfg.PlaceOf(p, key)
		straight, _, _ := raced(ds, key, pl.RouterPolicy, pl.RouterTunnel, away)
		if st, ok := tun.(snakeyTunnel); ok && !straight && st.fast != nil && st.fast.current() != nil {
			// Away, through the tunnel to the router, which has gone
			// past it.
			t, _ := cfg.Tunnel(way.Tunnel)
			out.Hops = d.tunnelPath(ctx, t, tun)
			break
		}
		saved, _ := cfg.SavedRouter(key)
		if pl.Action != config.PlaceRouterPolicy {
			out.Hops = []PathHop{{Kind: "router", Name: shownName(saved.Name, "router"), State: HopPassed,
				Notes: []string{"This router's own rules decide the way from here."}}}
			break
		}
		var cl *router.Client
		var info router.Info
		if away {
			if c, h, ok := d.askThroughTunnel(ctx, saved); ok {
				cl, info = c, h.Info
			}
		} else if seen != nil && seen.hello.Key == key {
			cl, info = seen.client, seen.hello.Info
		}
		out.Hops = d.routerPath(ctx, saved, pl, away, cl, info)
	}
	return out, nil
}

// TunnelPath asks the way behind a running tunnel.
func (d *Daemon) TunnelPath(ctx context.Context, id string) (Path, error) {
	ctx, cancel := context.WithTimeout(ctx, pathWait)
	defer cancel()
	d.mu.Lock()
	cfg, tun, offline := d.cfg, d.tunnels[id], d.offline
	up, why := d.tunnelUpLocked(id), d.errs[id]
	d.mu.Unlock()
	t, ok := cfg.Tunnel(id)
	if !ok {
		return Path{}, errors.New("there is no such tunnel")
	}
	out := Path{Hops: []PathHop{}}
	switch {
	case offline:
		out.Text = snakey.OfflineProblem
	case tun == nil && why != "":
		out.Text = why
	case tun == nil:
		out.Text = ErrNotUsed.Error()
	case !up:
		out.Text = "This tunnel is not connected."
	default:
		out.Text = tunnelText(cfg, id)
		out.Hops = d.tunnelPath(ctx, t, tun)
	}
	return out, nil
}

func policyByID(cfg *config.Config, id int) (config.Policy, bool) {
	for _, p := range cfg.Policies {
		if p.ID == id {
			return p, true
		}
	}
	return config.Policy{}, false
}

// shownName makes a name that a server gave itself fit to show.
func shownName(s, or string) string {
	if s = cleanText(s, 64); strings.TrimSpace(s) == "" {
		return or
	}
	return s
}

// cleanText is the first n letters of a server's words, without control
// characters.
func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

func ms(t time.Duration) float64 { return math.Round(float64(t)/float64(time.Millisecond)*10) / 10 }

// whyText is a sentence for the end of a chain.
func whyText(w pass.Why) string {
	switch w {
	case pass.WhyDown:
		return "It passes traffic on, but it has no connection to the next server."
	case pass.WhyUnknown:
		return "It passes traffic on, but the next server does not say who it is. It may be an older version."
	case pass.WhyMixed:
		return "From here, traffic goes different ways by its own rules."
	case pass.WhyOther:
		return "From here, traffic goes on through a tunnel of another kind, which cannot be skipped to."
	case pass.WhyFar:
		return "More servers follow than can be shown."
	case pass.WhyFull:
		return "The next server has no room for another pass."
	}
	return ""
}

// own is what a device's direct session does now.
type ownSession struct {
	at       int // the server it ends at, by its place; -1: none is up
	ms       float64
	protocol string
	trouble  string // why it is not up, if it is tried
	on       bool   // it is wanted
	fell     bool   // a server further on could not be reached
}

// session reads what a direct path does and measures it.
func (p *directPath) session(ctx context.Context) ownSession {
	if p == nil {
		return ownSession{at: -1}
	}
	p.look()
	p.mu.Lock()
	s := ownSession{at: -1, on: true, trouble: p.err, fell: p.fell}
	tun, up := p.tun, p.state == "up"
	if up && tun != nil {
		s.at, s.trouble = p.skips, ""
	}
	p.mu.Unlock()
	if s.at >= 0 {
		s.protocol = tun.Protocol()
		s.ms = pinged(ctx, tun)
	}
	return s
}

func pinged(ctx context.Context, t *snakey.Tunnel) float64 {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return ms(t.Ping(ctx))
}

// tunnelPath is the way behind one of the device's tunnels.
func (d *Daemon) tunnelPath(ctx context.Context, t config.Tunnel, tun running) []PathHop {
	name := shownName(t.Name, t.ID)
	st, ok := tun.(snakeyTunnel)
	if !ok {
		return []PathHop{{Kind: t.Type, Name: name, State: HopPassed,
			Notes: []string{"This kind of tunnel does not say what comes after its server."}}}
	}
	var own ownSession
	var rtt float64
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer caught(d.logf, "measuring a path", new(error))
		rtt = pinged(ctx, st.Tunnel)
		own = st.fast.session(ctx)
	}()
	servers := askPath(ctx, st.Tunnel)
	<-done
	if st.fast == nil {
		own.at = -1
	}
	if len(servers) == 0 && own.at >= 0 {
		return []PathHop{{Kind: "server", Name: name, State: HopSkipped, MS: rtt, Protocol: st.Protocol()}, straightHop("", own)}
	}
	if len(servers) == 0 {
		return []PathHop{{Kind: "server", Name: name, State: HopPassed, MS: rtt, Protocol: st.Protocol(),
			Notes: []string{"This server does not say what comes after it. It may be an older version."}}}
	}
	hops := serverHops(servers, own, pass.Reach(servers), false, t.FastHop)
	if hops[0].Name == "" {
		hops[0].Name = name
	}
	if own.at != 0 {
		hops[0].MS, hops[0].Protocol = rtt, st.Protocol()
	}
	return named(hops)
}

// askPath asks a tunnel's own server; nil: it does not know the question.
func askPath(ctx context.Context, t *snakey.Tunnel) []pass.PathHop {
	for _, c := range t.PassClients() {
		path, err := c.Path(ctx, pass.MaxHops)
		if err == nil && len(path) > 0 {
			return path
		}
		if no := (*pass.Refusal)(nil); errors.As(err, &no) {
			break
		}
	}
	return nil
}

func named(hops []PathHop) []PathHop {
	for i := range hops {
		hops[i].Name = shownName(hops[i].Name, hops[i].Kind)
	}
	return hops
}

// serverHops words the servers of a chain. behind: a router comes before
// them, so the first one can be connected to straight as well; for the
// device's own tunnel that is the ordinary session. reach is the furthest one
// that passes let a direct session be with (-1 behind a router: none), and
// fast that such a session is wanted.
func serverHops(servers []pass.PathHop, own ownSession, reach int, behind, fast bool) []PathHop {
	hops := make([]PathHop, 0, len(servers))
	last := len(servers) - 1
	for i, s := range servers {
		h := PathHop{Kind: "server", Name: s.Name, State: HopPassed}
		if s.Kind == "router" {
			h.Kind = "router"
		}
		if asker := "“" + shownName(s.Asker, "?") + "”"; !s.Passes {
			if i > 0 || behind {
				h.Notes = append(h.Notes, "This device cannot connect straight to it: passes are off here for "+asker+".")
			} else if last > 0 {
				h.Notes = append(h.Notes, "It cannot be skipped: passes are off here for "+asker+".")
			}
		}
		switch {
		case i < own.at:
			h.State = HopSkipped
		case i == own.at:
			h.State, h.MS, h.Protocol = HopStraight, own.ms, own.protocol
		case i < reach && own.at < 0:
			h.CanSkip = true
			if !fast {
				h.Notes = append(h.Notes, "Fast hop can skip it. It is off for this tunnel.")
			}
		}
		if own.at >= 0 && i == reach && own.at < reach {
			if own.fell {
				h.Notes = append(h.Notes, "It cannot be reached straight from here, so the servers before it pass traffic on.")
			} else {
				h.Notes = append(h.Notes, "This device tries to connect straight to it when it next asks for a pass.")
			}
		}
		if i == last {
			if why := whyText(s.End); why != "" {
				h.Notes = append(h.Notes, why)
			}
		}
		hops = append(hops, h)
	}
	if own.at > last {
		// The end of the chain does not answer now, but this device is
		// connected straight to it.
		hops = append(hops, straightHop("", own))
	}
	if own.at < 0 && own.on && (reach > 0 || behind && reach == 0) {
		hops[reach].Notes = append(hops[reach].Notes, notStraight(own.trouble))
	}
	return hops
}

func straightHop(name string, own ownSession) PathHop {
	return PathHop{Kind: "server", Name: shownName(name, "server"), State: HopStraight, MS: own.ms, Protocol: own.protocol}
}

func notStraight(trouble string) string {
	if trouble == "" {
		return "Connecting straight to it now."
	}
	return "Not connected straight to it yet: " + trouble
}

// routerPath is the way behind a policy of a saved router.
func (d *Daemon) routerPath(ctx context.Context, saved config.Router, pl config.Place, away bool, cl *router.Client, info router.Info) []PathHop {
	r := PathHop{Kind: "router", Name: shownName(saved.Name, "router"), State: HopPassed}
	note := func(s string) []PathHop {
		r.Notes = append(r.Notes, s)
		return []PathHop{r}
	}
	// past is with a session straight to what comes after the router. The
	// engine races the two ways (engine/race.go).
	past := func(name string, own ownSession) []PathHop {
		r.State = HopSkipped
		r.Notes = append(r.Notes, "New connections take the faster way: past it, or through it.")
		return []PathHop{r, straightHop(cmp.Or(name, pl.RouterPolicy), own)}
	}
	dp := d.directOf(saved.Key, pl, away)
	if cl == nil {
		if own := dp.session(ctx); own.at >= 0 {
			return past("", own)
		}
		return note("It does not answer, so the way after it is not known.")
	}
	var rp router.Policy
	found := false
	for _, p := range info.Policies {
		if p.Name == pl.RouterPolicy {
			rp, _, _ = p.Pick(pl.RouterTunnel)
			found = true
		}
	}
	if !found {
		if own := dp.session(ctx); own.at >= 0 {
			return past("", own)
		}
		return note("It does not offer the policy “" + pl.RouterPolicy + "”.")
	}
	own := ownSession{at: -1}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer caught(d.logf, "measuring a path", new(error))
		own = dp.session(ctx)
	}()
	var path router.Path
	var err error
	if info.Path {
		path, err = cl.Path(ctx, rp.ID, saved.Key)
	}
	<-done
	if own.at >= 0 {
		hops := past(path.Name, own)
		if len(path.Servers) == 0 {
			return hops
		}
	}
	if err != nil {
		return note("It did not say what comes after it: " + cleanText(err.Error(), 200))
	}
	if !info.Path {
		return note("This router does not say what comes after it. It may be an older version.")
	}
	if own.at < 0 {
		switch path.Why {
		case router.PathNoTunnel:
			return note("No tunnel of its policy works right now.")
		case router.PathDevices:
			return note("It cannot be skipped: its policy is limited to some devices.")
		case router.PathOther:
			r.Notes = []string{"It cannot be skipped: what comes next is no snakey server."}
			return []PathHop{r, {Kind: shownName(path.Kind, "server"), Name: shownName(path.Name, path.Tunnel), State: HopPassed,
				Notes: []string{"This kind of tunnel does not say what comes after its server."}}}
		case router.PathDown:
			return note("It cannot be skipped: its tunnel is not connected.")
		}
	}
	clash := path.Why == router.PathClash
	if len(path.Servers) == 0 {
		next := PathHop{Kind: "server", Name: shownName(path.Name, "server"), State: HopPassed}
		if clash { // the router could not ask it
			r.Notes = append(r.Notes, "It cannot be skipped: its own network has the same address as the next server.")
			return []PathHop{r, next}
		}
		next.Notes = []string{"This server does not say what comes after it. It may be an older version."}
		if own.on {
			r.CanSkip = true
			next.Notes = append(next.Notes, notStraight(own.trouble))
		}
		return []PathHop{r, next}
	}
	reach := pass.Reach(path.Servers)
	if clash || !path.Servers[0].Passes { // the router needs it to get this device a pass
		reach = -1
	}
	servers := serverHops(path.Servers, own, reach, true, true)
	r.CanSkip = own.at < 0 && reach >= 0
	if servers[0].Name == "" {
		servers[0].Name = path.Name
	}
	return named(append([]PathHop{r}, servers...))
}
