package daemon

import (
	"slices"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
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
	// Text is the phrase to show.
	Text string `json:"text"`
}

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

// straightWins: the direct path to the router's policy is up and has
// connected faster lately than the router's way (what the engine goes
// by for each new connection, engine/race.go).
func straightWins(ds []DirectStatus, routerKey, policy string, away bool) bool {
	for _, s := range ds {
		if s.Router == routerKey && s.RouterPolicy == policy && s.Away == away {
			return s.State == "up" && s.DirectMS > 0 && s.RouterMS > 0 && s.DirectMS < s.RouterMS
		}
	}
	return false
}

// policyWaysLocked says how each policy's connections go now. at is the
// saved router whose network this is ("" away). d.mu is held.
func (d *Daemon) policyWaysLocked(at string, paused bool, ds []DirectStatus) []PolicyWay {
	cfg := d.cfg
	prof, _ := cfg.ProfileAt(at)
	out := make([]PolicyWay, 0, len(cfg.Policies))
	for _, p := range cfg.Policies {
		w := PolicyWay{ID: p.ID}
		on := cfg.MayRun(p) && (prof != nil && prof.Has(p.ID) || prof == nil && p.Enabled)
		switch {
		case !on:
			w.State, w.Text = WayOff, "Off"
		case paused:
			w.State, w.Text = WayPaused, "Paused"
		default:
			d.policyWayLocked(&w, cfg.Effective(p), at, ds)
		}
		out = append(out, w)
	}
	return out
}

func (d *Daemon) policyWayLocked(w *PolicyWay, p config.Policy, at string, ds []DirectStatus) {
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
				w.State, w.Text = WayBlock, "Blocked: "+why
			} else {
				w.State, w.Text = WayDirect, "Not tunnelled: "+why
			}
			return
		}
		if straightWins(ds, at, pl.RouterPolicy, false) {
			w.State, w.Text = WayServer, serverText(pl.RouterPolicy)
			return
		}
		w.State, w.Text = WayRouter, routerText(here.Name, pl.RouterPolicy)
	default: // tunnel, via
		tunnels := p.Tunnels
		var via config.Router
		viaPolicy := ""
		if pl.Action == config.ActionVia {
			via, _ = routerByKey(cfg, pl.Via)
			if rp := cfg.PlaceOf(p, pl.Via); rp.Action == config.PlaceRouterPolicy {
				viaPolicy = rp.RouterPolicy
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
				if viaPolicy != "" && straightWins(ds, via.Key, viaPolicy, true) {
					w.State, w.Text = WayServer, serverText(viaPolicy)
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
		case len(tunnels) == 0 && kill:
			w.State, w.Text = WayBlock, "Blocked: no tunnel is chosen"
		case len(tunnels) == 0:
			w.State, w.Text = WayDirect, "Not tunnelled: no tunnel is chosen"
		case kill:
			w.State, w.Text = WayBlock, "Blocked: no tunnel is up"
		default:
			w.State, w.Text = WayDirect, "Not tunnelled: no tunnel is up"
		}
	}
}

// recordWay is the phrase for the way a connection went ("" for a name
// lookup: the apps say where the question went).
func recordWay(cfg *config.Config, r engine.Record) string {
	if r.Lookup {
		return ""
	}
	v := r.Verdict
	switch {
	case r.Via == "block":
		return "Blocked"
	case r.Via == "direct":
		switch {
		case v.Matched && v.Action == config.ActionDirect && v.Place != "" && v.Place != "away":
			// At a router that decides itself: the router routes it.
			return routerText(v.Place, "")
		case v.Matched && (v.Action == config.ActionTunnel || v.Action == config.ActionRouter):
			return "Not tunnelled: no tunnel was up"
		}
		return "Not tunnelled"
	case len(r.Via) > 7 && r.Via[:7] == "router:":
		policy := r.Via[7:]
		if r.Straight {
			return serverText(policy)
		}
		return routerText(v.Place, policy)
	}
	if v.Via != "" {
		if rt, ok := routerByName(cfg, v.Via); ok && rt.Tunnel == r.Via {
			policy := ""
			for _, p := range cfg.Policies {
				if p.ID != v.Policy {
					continue
				}
				if rp := cfg.PlaceOf(p, rt.Key); rp.Action == config.PlaceRouterPolicy {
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
