package daemon

import (
	"fmt"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/shared/config"
)

// Ways say how connections go, in one set of phrases every app shows
// as they are: for each policy how its connections go right now
// (Status.Policies), and for each connection the way it went
// (Record.Way). The phrases:
//
//	Connected to tunnel “Home WG”                       the device's own tunnel
//	Connected through router “Home” to “Snakey Tunnel”  relayed by a saved router to one of its policies
//	Connected through router “Home”                     the router's own rules route it
//	Connected straight to the server of “Snakey Tunnel” this device's own session with that policy's server (a pass)
//	… “Snakey Tunnel · US server” …                     the tunnel picked in that policy, while it is in use
//	Connecting to tunnel “Home WG”                      the tunnel is expected up soon; connections wait for it
//	Not tunnelled / Not tunnelled: <why>                out as it is
//	Blocked / Blocked: <why>                            refused
//	Paused, Off

// Way states (PolicyWay.State).
const (
	WayTunnel     = "tunnel"     // through one of the device's tunnels
	WayRouter     = "router"     // relayed by a saved router
	WayServer     = "server"     // straight to a router policy's far server
	WayConnecting = "connecting" // waiting for a tunnel
	WayDirect     = "direct"     // not tunnelled
	WayBlock      = "block"      // blocked
	WayPaused     = "paused"
	WayOff        = "off"
)

// PolicyWay is how one policy's connections go right now.
type PolicyWay struct {
	ID    int    `json:"id"`
	State string `json:"state"`
	// Tunnel is the device's tunnel used (or waited for), by id.
	Tunnel string `json:"tunnel,omitempty"`
	// Router is the saved router's name (WayRouter, WayServer) and
	// RouterPolicy that router's policy.
	Router       string `json:"router,omitempty"`
	RouterPolicy string `json:"router_policy,omitempty"`
	// RouterTunnel is the name of the tunnel picked in that policy, ""
	// when the router's policy chooses.
	RouterTunnel string `json:"router_tunnel,omitempty"`
	// Text is the phrase to show.
	Text string `json:"text"`
	// Problem says that something the policy relies on does not work,
	// and what that does to its traffic ("": nothing is wrong, or it is
	// not known yet). What was set up that way (a policy that blocks, no
	// tunnel chosen, a tunnel that is switched off) is no problem.
	Problem string `json:"problem,omitempty"`
}

// Way problems (PolicyWay.Problem), for the apps' notifications.
const (
	ProblemDirect  = "direct"  // its traffic goes out as it is
	ProblemBlocked = "blocked" // its traffic does not get through
	ProblemBackup  = "backup"  // one of its tunnels is down, another carries the traffic
)

func quoted(s string) string { return "“" + s + "”" }

func tunnelText(cfg *config.Config, id string) string {
	return "Connected to tunnel " + quoted(tunnelName(cfg, id))
}

func tunnelName(cfg *config.Config, id string) string {
	if t, ok := cfg.Tunnel(id); ok && t.Name != "" {
		return t.Name
	}
	return id
}

func routerText(router, policy string) string {
	if policy == "" {
		return "Connected through router " + quoted(router)
	}
	return "Connected through router " + quoted(router) + " to " + quoted(policy)
}

// policyLabel is a router's policy with the tunnel picked in it.
func policyLabel(policy, tunnelName string) string {
	if policy == "" || tunnelName == "" {
		return policy
	}
	return policy + " · " + tunnelName
}

func serverText(policy string) string {
	return "Connected straight to the server of " + quoted(policy)
}

func routerByName(cfg *config.Config, name string) (config.Router, bool) {
	for _, r := range cfg.Routers {
		if r.Name == name {
			return r, true
		}
	}
	return config.Router{}, false
}

func routerByKey(cfg *config.Config, key string) (config.Router, bool) {
	for _, r := range cfg.Routers {
		if r.Key == key {
			return r, true
		}
	}
	return config.Router{}, false
}

// tunnelUp: the tunnel runs and says nothing is wrong. d.mu is held.
func (d *Daemon) tunnelUpLocked(id string) bool {
	t, ok := d.tunnels[id]
	if !ok {
		return false
	}
	if p, ok := t.(interface{ Problem() string }); ok && p.Problem() != "" {
		return false
	}
	return true
}

// wgSession is how long a WireGuard session lasts: no packet goes through
// one older than this (REJECT_AFTER_TIME, WireGuard's paper, 6.1), so a
// tunnel that is used makes a new one before.
const wgSession = 180 * time.Second

// wgTries is how long WireGuard goes on asking a silent server for a
// session after a use (REKEY_ATTEMPT_TIME, same section). After that it
// sends nothing until the next use, so whether the server is back is not
// known. The apps tell a problem only when it lasts longer than this: one
// connection during a short outage is not told.
const wgTries = 90 * time.Second

// silentLocked: the tunnel was asked just now to carry a connection, had
// time to connect before, and its server has not answered. Nothing else
// tells of a WireGuard server that is gone, and only policies with a
// choice of tunnels have theirs checked (health.go). d.mu is held.
func (d *Daemon) silentLocked(id string, now time.Time) bool {
	t, ok := d.tunnels[id]
	if !ok {
		return false
	}
	until, waits := d.waiting[id]
	used := d.eng.TunnelUse(id).Last
	if used.IsZero() || now.Sub(used) > wgTries || waits && (until.IsZero() || !used.After(until)) {
		return false
	}
	_, _, seen := t.counters()
	if seen.IsZero() {
		return true
	}
	// The others say since when they are connected.
	conf, _ := d.cfg.Tunnel(id)
	return conf.Type == config.TypeWireGuard && used.Sub(seen) > wgSession
}

// tunnelProblemLocked is the Problem of a policy that may use tunnels
// (via: the one to a saved router), whose way now is w. kill: its traffic
// never goes out as it is. straight: a direct path carries it, whatever
// the tunnel does. d.mu is held.
func (d *Daemon) tunnelProblemLocked(w *PolicyWay, tunnels []string, via string, kill, straight bool, silent func(string) bool) string {
	works, fails, waits := straight, false, false
	now := time.Now()
	for _, id := range tunnels {
		if t, ok := d.cfg.Tunnel(id); !ok || !t.Enabled {
			continue
		}
		// The checks do not count for a tunnel to a saved router: it may
		// lead to that router's network alone.
		down := false
		if t, ok := d.tunnels[id]; ok && id != via {
			down = d.healthOfLocked(id, t).Down
		}
		until, wait := d.waiting[id]
		switch {
		case d.tunnelUpLocked(id) && !down && !silent(id):
			works = true
		case wait && (until.IsZero() || now.Before(until)):
			waits = true
		default:
			fails = true
		}
	}
	switch {
	case !fails || w.State == WayConnecting:
		return ""
	case w.State == WayDirect:
		return ProblemDirect
	case w.State == WayBlock:
		return ProblemBlocked
	case works:
		return ProblemBackup
	case waits:
		return ""
	}
	// It is up, but nothing answers through it: each connection tries it
	// and then goes out as it is, unless the kill switch is on
	// (engine.dialUsual).
	if kill {
		return ProblemBlocked
	}
	return ProblemDirect
}

// raced is how the direct path to the router's policy fares: whether it
// is up, and how many of the raced connections went straight (each new
// connection takes the way that connects first, engine/race.go).
func raced(ds []DirectStatus, routerKey, policy, tunnel string, away bool) (up bool, straight, all int) {
	for _, s := range ds {
		if s.Router == routerKey && s.RouterPolicy == policy && s.RouterTunnel == tunnel && s.Away == away {
			return s.State == "up", s.DirectWins, s.DirectWins + s.RouterWins
		}
	}
	return false, 0, 0
}

// racedWay words a router policy with its direct path up. Both ways are
// in use, so both are named, with how the connections split: at home
// the two are about as fast, and which one wins changes all the time.
func racedWay(w *PolicyWay, router, policy string, straight, all int) {
	switch {
	case all == 0:
		w.State, w.Text = WayRouter, routerText(router, policy)+"; the straight way to its server is ready"
	case straight == all:
		w.State, w.Text = WayServer, serverText(policy)
	default:
		w.State = WayRouter
		if straight*2 > all {
			w.State = WayServer
		}
		w.Text = fmt.Sprintf("%s and straight to its server (%d of %d connections went straight)", routerText(router, policy), straight, all)
	}
}

// policyWaysLocked says how each policy's connections go now. at is the
// saved router whose network this is ("" away). d.mu is held.
func (d *Daemon) policyWaysLocked(at string, paused bool, ds []DirectStatus) []PolicyWay {
	cfg := d.cfg
	prof, _ := cfg.ProfileAt(at)
	out := make([]PolicyWay, 0, len(cfg.Policies))
	// Each tunnel is asked once, however many policies use it.
	now, known := time.Now(), map[string]bool{}
	silent := func(id string) bool {
		s, ok := known[id]
		if !ok {
			s = d.silentLocked(id, now)
			known[id] = s
		}
		return s
	}
	for _, p := range cfg.Policies {
		w := PolicyWay{ID: p.ID}
		on := cfg.MayRun(p) && (prof != nil && prof.Has(p.ID) || prof == nil && p.Enabled)
		switch {
		case !on:
			w.State, w.Text = WayOff, "Off"
		case paused:
			w.State, w.Text = WayPaused, "Paused"
		default:
			d.policyWayLocked(&w, cfg.EffectiveIn(p, prof), at, ds, silent)
		}
		out = append(out, w)
	}
	return out
}

// byHealthLocked orders a policy's tunnels as the engine does
// (engine/health.go): those nothing answers through last, those known to
// come out in another country not at all; first, the fastest, first. via is
// the tunnel to a saved router, which keeps its place. d.mu is held.
func (d *Daemon) byHealthLocked(tunnels []string, via, country, first string) []string {
	var front, up, down []string
	for _, id := range tunnels {
		h := TunnelHealth{}
		if t, ok := d.tunnels[id]; ok && id != via {
			h = d.healthOfLocked(id, t)
		}
		switch {
		case country != "" && h.Country != "" && h.Country != country:
		case h.Down:
			down = append(down, id)
		case id == via || id == first:
			front = append(front, id)
		default:
			up = append(up, id)
		}
	}
	if len(front) == 2 && front[1] == via {
		slices.Reverse(front)
	}
	return slices.Concat(front, up, down)
}

func (d *Daemon) policyWayLocked(w *PolicyWay, p config.Policy, at string, ds []DirectStatus, silent func(string) bool) {
	cfg := d.cfg
	kill := config.On(p.KillSwitch)
	pl := cfg.PlaceOf(p, at)
	here, _ := routerByKey(cfg, at)
	switch pl.Action {
	case config.ActionBlock:
		w.State, w.Text = WayBlock, "Blocked"
	case config.ActionDirect:
		w.State, w.Text = WayDirect, "Not tunnelled"
	case config.PlaceRouterDecides:
		w.State, w.Router, w.Text = WayRouter, here.Name, routerText(here.Name, "")
	case config.PlaceRouterPolicy:
		w.Router, w.RouterPolicy = here.Name, pl.RouterPolicy
		if d.home.Marking == "" || slices.Contains(d.home.Missing, pl.RouterPolicy) {
			why := "router " + quoted(here.Name) + " does not offer " + quoted(pl.RouterPolicy)
			if d.home.Marking == "" {
				why = "router " + quoted(here.Name) + " cannot be handed connections"
			}
			if kill {
				w.State, w.Text, w.Problem = WayBlock, "Blocked: "+why, ProblemBlocked
			} else {
				w.State, w.Text, w.Problem = WayDirect, "Not tunnelled: "+why, ProblemDirect
			}
			return
		}
		for _, rp := range d.home.Policies {
			if rp.Name == pl.RouterPolicy {
				_, w.RouterTunnel, _ = rp.Pick(pl.RouterTunnel)
			}
		}
		label := policyLabel(pl.RouterPolicy, w.RouterTunnel)
		if up, n, all := raced(ds, at, pl.RouterPolicy, pl.RouterTunnel, false); up {
			racedWay(w, here.Name, label, n, all)
			return
		}
		w.State, w.Text = WayRouter, routerText(here.Name, label)
	default: // tunnel, via
		tunnels := p.Tunnels
		var via config.Router
		viaPolicy, viaTunnel := "", ""
		if pl.Action == config.ActionVia {
			via, _ = routerByKey(cfg, pl.Via)
			if rp := cfg.PlaceOf(p, pl.Via); rp.Action == config.PlaceRouterPolicy {
				viaPolicy, viaTunnel = rp.RouterPolicy, rp.RouterTunnel
			}
			tunnels = nil
			if via.Tunnel != "" {
				tunnels = []string{via.Tunnel}
			}
			if p.ViaFallback == config.FallbackBlock {
				kill = true
			} else {
				tunnels = append(tunnels, p.Tunnels...)
			}
		}
		waiting := ""
		now := time.Now()
		all := len(tunnels)
		tunnels = d.byHealthLocked(tunnels, via.Tunnel, p.Country, d.picks[p.ID].id)
		straight := false
		defer func() {
			if w.Problem == "" {
				w.Problem = d.tunnelProblemLocked(w, tunnels, via.Tunnel, kill, straight, silent)
			}
		}()
		for _, id := range tunnels {
			if until, ok := d.waiting[id]; ok && (until.IsZero() || now.Before(until)) && waiting == "" {
				waiting = id
			}
			if !d.tunnelUpLocked(id) {
				continue
			}
			w.Tunnel = id
			if via.Key != "" && id == via.Tunnel {
				w.Router, w.RouterPolicy = via.Name, viaPolicy
				if up, n, all := raced(ds, via.Key, viaPolicy, viaTunnel, true); viaPolicy != "" && up {
					straight = true
					racedWay(w, via.Name, viaPolicy, n, all)
					return
				}
				w.State, w.Text = WayRouter, routerText(via.Name, viaPolicy)
				return
			}
			w.State, w.Text = WayTunnel, tunnelText(cfg, id)
			return
		}
		switch {
		case waiting != "":
			w.State, w.Tunnel, w.Text = WayConnecting, waiting, "Connecting to tunnel "+quoted(tunnelName(cfg, waiting))
		case all > 0 && len(tunnels) == 0 && kill:
			w.State, w.Text, w.Problem = WayBlock, "Blocked: no tunnel comes out in "+p.Country, ProblemBlocked
		case all > 0 && len(tunnels) == 0:
			w.State, w.Text, w.Problem = WayDirect, "Not tunnelled: no tunnel comes out in "+p.Country, ProblemDirect
		case all == 0 && missingText(cfg, p.Missing) != "":
			w.State, w.Text = WayBlock, "Blocked: "+missingText(cfg, p.Missing)
		case all == 0 && kill:
			w.State, w.Text = WayBlock, "Blocked: no tunnel is chosen"
		case all == 0:
			w.State, w.Text = WayDirect, "Not tunnelled: no tunnel is chosen"
		case kill:
			w.State, w.Text = WayBlock, "Blocked: no tunnel is up"
		default:
			w.State, w.Text = WayDirect, "Not tunnelled: no tunnel is up"
		}
	}
}

// missingText says what of a policy this device lacks ("": nothing with a
// name). A router saved since is not lacking any more.
func missingText(cfg *config.Config, list []config.Missing) string {
	for _, m := range list {
		switch m.Kind {
		case config.MissingTunnel:
			return "tunnel " + quoted(m.Name) + " is not on this device"
		case config.MissingRouter:
			if _, saved := cfg.SavedRouter(m.ID); !saved {
				return "router " + quoted(m.Name) + " is not saved on this device"
			}
		}
	}
	return ""
}

// recordWay is the phrase for the way a connection went ("" for a name
// lookup: the apps say where the question went).
func recordWay(cfg *config.Config, r engine.Record) string {
	if r.Lookup {
		return ""
	}
	v := r.Verdict
	switch {
	case r.Faked:
		return "Answered by Snake: a fake response"
	case r.NoQUIC:
		return "Blocked: QUIC, so that the app takes TCP, which can be intercepted"
	case r.Via == "block":
		return "Blocked"
	case r.Via == "direct":
		switch {
		case v.RouterDecides:
			return routerText(v.Place, "")
		case v.Matched && (v.Action == config.ActionTunnel || v.Action == config.ActionRouter):
			if r.Elsewhere {
				return "Not tunnelled: no tunnel comes out in " + v.Country
			}
			return "Not tunnelled: no tunnel was up"
		}
		return "Not tunnelled"
	case len(r.Via) > 7 && r.Via[:7] == "router:":
		policy := r.Via[7:]
		policy = policyLabel(policy, v.RouterTunnelName)
		if r.Straight {
			return serverText(policy)
		}
		return routerText(v.Place, policy)
	}
	if v.Via != "" {
		if rt, ok := routerByName(cfg, v.Via); ok && rt.Tunnel == r.Via {
			policy, at := "", ""
			if here, ok := routerByName(cfg, v.Place); ok {
				at = here.Key
			}
			prof, _ := cfg.ProfileAt(at)
			for _, p := range cfg.Policies {
				if p.ID != v.Policy {
					continue
				}
				if rp := cfg.PlaceOf(cfg.EffectiveIn(p, prof), rt.Key); rp.Action == config.PlaceRouterPolicy {
					policy = rp.RouterPolicy
				}
			}
			if r.Straight && policy != "" {
				return serverText(policy)
			}
			return routerText(rt.Name, policy)
		}
	}
	return tunnelText(cfg, r.Via)
}
