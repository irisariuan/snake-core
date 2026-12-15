package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/tag"
)

// Connected mode. The device is "at home" when the router of the network
// it is on proves, with a signature, that it holds the key saved in the
// configuration. At home the router carries the traffic and the device
// only marks the connections of policies that name a policy of the
// router; its own tunnels are not used. Anywhere else the device works
// as in isolated mode.

// Home states.
const (
	HomeOff   = "off"   // isolated mode
	HomeAway  = "away"  // connected mode, not on the home network
	HomeFound = "found" // a snake router is here, but it is not the saved one
	HomeAt    = "home"  // on the home network
)

// HomeStatus is the state of connected mode, for the app.
type HomeStatus struct {
	State string `json:"state"`
	// Router is the address of the snake router of this network, when
	// there is one; Key its public key (save it as the configuration's
	// router to make this network home) and Fingerprint a short form of
	// the key.
	Router string `json:"router,omitempty"`
	Key    string `json:"key,omitempty"`
	// Name and Group are the saved router's, when this is one.
	Name        string `json:"name,omitempty"`
	Group       string `json:"group,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Version     string `json:"version,omitempty"`
	// Policies are the router's policies the device may choose.
	Policies []router.Policy `json:"policies"`
	// Marking is how connections are handed over: "tag" (a value on the
	// packets), "register" (the router is told about each connection)
	// or "" when neither works.
	Marking string `json:"marking,omitempty"`
	// Missing are names of router policies the configuration uses that
	// the router does not offer.
	Missing []string  `json:"missing,omitempty"`
	Error   string    `json:"error,omitempty"`
	Checked time.Time `json:"checked"`
}

// HomeEvery is how often the network is looked at again.
var HomeEvery = 30 * time.Second

// WatchHome keeps the home state current until ctx ends. Changes of the
// configuration and waking from sleep trigger a look of their own.
func (d *Daemon) WatchHome(ctx context.Context) {
	t := time.NewTicker(HomeEvery)
	defer t.Stop()
	for {
		d.CheckHome(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.homeKick:
		}
	}
}

// kickHome asks WatchHome to look now.
func (d *Daemon) kickHome() {
	select {
	case d.homeKick <- struct{}{}:
	default:
	}
}

// CheckHome looks at the network once and tells the engine.
func (d *Daemon) CheckHome(ctx context.Context) HomeStatus {
	cfg := d.Config()
	st, routes, home := d.lookHome(ctx, cfg)
	// A configuration saved meanwhile looks again (apply kicks it).
	if d.Config() == cfg {
		d.lookDirect(ctx, cfg, home, routes)
	}
	st.Checked = time.Now()
	d.mu.Lock()
	// A configuration saved while this ran decides again.
	if d.cfg == cfg {
		was := d.home.State
		d.home = st
		at := ""
		if st.State == HomeAt {
			at = st.Key
		}
		d.eng.SetHome(at, routes)
		d.setLocalLocked(cfg, home)
		if was != st.State {
			d.logf("connected mode: %s%s", st.State, map[bool]string{true: " (" + st.Error + ")", false: ""}[st.Error != ""])
		}
	}
	d.mu.Unlock()
	return st
}

func (d *Daemon) lookHome(ctx context.Context, cfg *config.Config) (HomeStatus, map[string]engine.RouterRoute, *homeRouter) {
	st := HomeStatus{State: HomeOff, Policies: []router.Policy{}}
	if !cfg.WatchesRouters() {
		return st, nil, nil
	}
	st.State = HomeAway
	gw := d.sys.Gateway()
	if !gw.IsValid() {
		st.Error = "this network has no router"
		return st, nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Saved routers may use other API ports: each one is asked.
	var cl *router.Client
	var h router.Hello
	var err error
	for _, port := range cfg.RouterPorts() {
		c := router.New(netip.AddrPortFrom(gw, uint16(port)), d.sys.DialDirect)
		hh, e := c.Hello(ctx, 0)
		if e == nil {
			cl, h, err = c, hh, nil
			break
		}
		if cl == nil && err == nil {
			err = e
		}
	}
	if cl == nil {
		st.Error = "no snake router on this network: " + err.Error()
		return st, nil, nil
	}
	st.Router, st.Key, st.Fingerprint, st.Version = gw.String(), h.Key, router.Fingerprint(h.Key), h.Info.Version
	if h.Info.Policies != nil {
		st.Policies = h.Info.Policies
	}
	saved, ok := cfg.SavedRouter(h.Key)
	if !ok {
		st.State = HomeFound
		return st, nil, nil
	}
	st.State = HomeAt
	st.Name, st.Group = saved.Name, saved.Group
	d.rememberRouter(saved.Key, cl.Addr())

	// Does a DSCP value reach the router from here? Ask again with one.
	marking := ""
	if len(h.Info.Policies) > 0 {
		probe := h.Info.Policies[0].Tag
		if h2, err := cl.Hello(ctx, probe); err == nil && h2.Key == h.Key && h2.SeenDSCP == probe {
			marking = "tag"
		}
	}
	if marking == "" && h.Info.Flows {
		marking = "register"
	}
	st.Marking = marking

	offered := map[string]router.Policy{}
	for _, p := range h.Info.Policies {
		offered[p.Name] = p
	}
	// The router policies the policies use on this router's network.
	routes := map[string]engine.RouterRoute{}
	missing := map[string]bool{}
	prof, _ := cfg.ProfileAt(saved.Key)
	for _, p := range cfg.Policies {
		on := cfg.On(p, prof)
		p = cfg.Effective(p)
		pl := cfg.PlaceOf(p, saved.Key)
		want := pl.RouterPolicy
		if !on || pl.Action != config.PlaceRouterPolicy {
			continue
		}
		if _, done := routes[want]; done {
			continue
		}
		rp, ok := offered[want]
		rr := engine.RouterRoute{Name: want}
		switch {
		case !ok:
			if !missing[want] {
				missing[want] = true
				st.Missing = append(st.Missing, want)
			}
		case marking == "tag":
			rr.Mark = func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: rp.Tag}, nil }
		case marking == "register":
			rr.Mark = func(dst netip.AddrPort) (tag.Mark, error) {
				// The router learns the device's address from the
				// request, which goes over IPv4.
				if !dst.Addr().Unmap().Is4() {
					return tag.Mark{}, errors.New("IPv6 connections cannot be registered with the router")
				}
				return tag.Mark{Register: func(_ context.Context, proto string, port int, to netip.AddrPort) error {
					return cl.Register(rp.ID, proto, port, to.Addr())
				}}, nil
			}
		}
		routes[want] = rr
	}
	if marking == "" && len(routes) > 0 {
		st.Error = "the router sees neither tagged packets from this device nor can connections be registered"
	}
	if len(st.Missing) > 0 {
		st.Error = fmt.Sprintf("the router does not offer: %v", st.Missing)
	}
	return st, routes, &homeRouter{key: saved.Key, name: saved.Name, client: cl, offered: offered}
}

// setLocalLocked tells the snakey tunnel that ends at the router this
// device is at (Router.Tunnel) the router's address on this network, so
// it connects there rather than at the public name or address, which may
// be stale (a public IP that changed) or not reachable from inside. Every
// other snakey tunnel forgets it. home is nil away. d.mu is held.
func (d *Daemon) setLocalLocked(cfg *config.Config, home *homeRouter) {
	id, at := "", netip.Addr{}
	if home != nil && home.client != nil {
		if saved, ok := cfg.SavedRouter(home.key); ok && saved.Tunnel != "" {
			id, at = saved.Tunnel, home.client.Addr().Addr()
		}
	}
	for tid, rt := range d.tunnels {
		st, ok := rt.(snakeyTunnel)
		if !ok {
			continue
		}
		if tid == id {
			st.SetLocal(at)
		} else {
			st.SetLocal(netip.Addr{})
		}
	}
}
