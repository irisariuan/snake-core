package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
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
	Missing []string `json:"missing,omitempty"`
	Error   string   `json:"error,omitempty"`
	// Checked is when the network was looked at last. It is zero before
	// the first look on a network: State is then not known yet.
	Checked time.Time `json:"checked"`
}

// HomeEvery is how often the network is looked at again.
var HomeEvery = 30 * time.Second

// HomeRetry is how soon the network is looked at again after the home
// router did not answer, and HomeMisses how many such looks in a row
// are needed before the device counts as away. One request that got no
// answer (a busy router, a moment without Wi-Fi) must not turn the
// device away from home: every connection handed to the router would
// be refused, or go another way, until the next look. A network that
// really changed is noticed apart from this (NetworkChanged), and
// forgets the router at once.
var (
	HomeRetry  = 3 * time.Second
	HomeMisses = 3
)

// seenRouter is what the last look at the network found: the snake
// router there and how its policies are reached. It does not depend on
// the configuration, so a saved configuration is applied to it without
// asking the router again.
type seenRouter struct {
	gw      netip.Addr
	client  *router.Client
	hello   router.Hello
	marking string
	// asked: the router's key was a saved one, so it was asked whether
	// the tag arrives (marking is known).
	asked bool
	// misses counts looks in a row that got no answer from this router
	// (noAnswer) or no tag through to it (noTag).
	noAnswer, noTag int
}

// WatchHome keeps the home state current until ctx ends. Changes of the
// configuration and waking from sleep trigger a look of their own.
func (d *Daemon) WatchHome(ctx context.Context) {
	for {
		d.CheckHome(ctx)
		d.mu.Lock()
		wait := HomeEvery
		if s := d.seen; s != nil && (s.noAnswer > 0 || s.noTag > 0) {
			wait = HomeRetry
		}
		d.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-d.homeKick:
			t.Stop()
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

// refusalLookGap is the least time between two looks for this reason: a
// router that keeps refusing is not asked for each connection.
const refusalLookGap = 10 * time.Second

// lookAfterRefusal looks at the router again after it did not take a
// connection.
func (d *Daemon) lookAfterRefusal() {
	now, last := time.Now().UnixNano(), d.refusalLook.Load()
	if now-last >= int64(refusalLookGap) && d.refusalLook.CompareAndSwap(last, now) {
		d.kickHome()
	}
}

// CheckHome looks at the network once and tells the engine.
func (d *Daemon) CheckHome(ctx context.Context) HomeStatus {
	d.mu.Lock()
	cfg, prev, gen := d.cfg, d.seen, d.seenGen
	d.mu.Unlock()
	seen, problem := d.probeHome(ctx, cfg, prev)
	st, routes, home := d.homeFor(cfg, seen, problem)
	// A configuration saved meanwhile looks again (apply kicks it).
	d.mu.Lock()
	same := d.cfg == cfg
	d.mu.Unlock()
	if same {
		d.lookDirect(ctx, cfg, home, routes)
		d.askAway(cfg, home)
	}
	st.Checked = time.Now()
	d.mu.Lock()
	// A configuration saved while this ran decides again, and so does
	// a network that changed meanwhile.
	if d.cfg == cfg && d.seenGen == gen {
		was := d.home.State
		d.seen = seen
		d.home = st
		at := ""
		if st.State == HomeAt {
			at = st.Key
		}
		turns, profile := d.eng.HomeKnown(at, routes)
		d.turnLocked(turns, profile)
		d.sendHealthLocked() // another profile's exits may have another fastest tunnel
		d.setLocalLocked(cfg, home)
		if was != st.State {
			d.logf("connected mode: %s%s", st.State, map[bool]string{true: " (" + st.Error + ")", false: ""}[st.Error != ""])
		}
	}
	d.mu.Unlock()
	if same {
		at := ""
		if home != nil {
			at = home.key
		}
		d.lookFollows(cfg, at)
	}
	return st
}

// turnLocked turns policies on and off where a change of the network asks for it, beside
// the looks at the network, as tunnels may take long to open. What fails is tried again
// at the next look. d.mu is held.
func (d *Daemon) turnLocked(turns []decide.Turn, profile int) {
	if len(turns) > 0 {
		if d.turns == nil {
			d.turns = map[int][]decide.Turn{}
		}
		rest := slices.DeleteFunc(d.turns[profile], func(o decide.Turn) bool { // the newer one counts
			return slices.ContainsFunc(turns, func(t decide.Turn) bool { return t.ID == o.ID })
		})
		d.turns[profile] = append(rest, turns...)
	}
	if !d.turning && (len(d.turns) > 0 || d.path != "" && d.eng.At() != d.placed) {
		d.turning = true
		go d.turnByNetwork()
	}
}

// turnByNetwork does what turnLocked has gathered, and keeps where the device is for the
// next start. Only one runs at a time.
func (d *Daemon) turnByNetwork() {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() { d.turning = false }()
	for len(d.turns) > 0 {
		for profile, turns := range d.turns {
			turns = slices.Clone(turns)
			d.mu.Unlock()
			err := d.turnPolicies(turns, profile)
			if err == nil {
				d.applyNext() // where nothing was to change, as that was saved just now: it may not be in use
			}
			d.mu.Lock()
			if err != nil {
				d.logf("rules that start when the network changes could not turn policies on or off, and try again: %v", err)
				return
			}
			if slices.Equal(d.turns[profile], turns) { // else there are newer ones
				delete(d.turns, profile)
			}
		}
	}
	d.eng.Turned()
	if at, known := d.eng.Placed(); known && at != d.placed && d.path != "" && !d.ending() {
		d.mu.Unlock()
		err := d.keepPlace(at)
		d.mu.Lock()
		if err != nil {
			d.logf("keeping which network this is: %v", err)
			return
		}
		d.placed = at
	}
}

// turnedLocked tells the engine once cfg, which has just come into use, has all that
// turnLocked has gathered: its tunnels may take long to open. d.mu is held.
func (d *Daemon) turnedLocked(cfg *config.Config) {
	if d.next != nil {
		return // newer settings wait, in which it may be different again
	}
	for profile, turns := range d.turns {
		prof, ok := cfg.Profile(profile)
		if profile != 0 && !ok {
			continue // it is gone, and with it what was on in it
		}
		for _, t := range turns {
			i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == t.ID })
			if i < 0 {
				continue
			}
			on := cfg.Policies[i].Enabled
			if prof != nil {
				on = prof.Has(t.ID)
			}
			if on != t.On {
				return
			}
		}
	}
	d.eng.Turned()
}

// lastPlace is the file with the key of the saved router on whose network the device is,
// or nothing: rules with on join(...) and on leave(...) start at the next start of Snake
// if it was moved meanwhile.
func (d *Daemon) lastPlace() string { return filepath.Join(filepath.Dir(d.path), "network") }

func (d *Daemon) readPlace() {
	if b, err := os.ReadFile(d.lastPlace()); err == nil {
		d.placed = string(b)
		d.eng.SetLast(d.placed)
	} else {
		d.placed = "?" // none is
	}
}

func (d *Daemon) keepPlace(at string) error {
	d.cfgMu.Lock() // Close waits for it
	defer d.cfgMu.Unlock()
	if d.ending() {
		return ErrClosed
	}
	f, err := os.CreateTemp(filepath.Dir(d.path), ".network-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(at)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), d.lastPlace())
}

// forgetRouterLocked drops what was seen of the network's router: the
// device moved to another network. The status keeps the old state until
// the look that follows, marked as not checked. d.mu is held.
func (d *Daemon) forgetRouterLocked() {
	d.seen = nil
	d.home.Checked = time.Time{}
	d.seenGen++
}

// applyHomeLocked puts a new configuration to use on the network as it
// was last seen, without asking the router again: at home, connections
// keep being handed to the router while the settings are saved. The
// look that follows (kickHome) checks the router and adds the direct
// paths. d.mu is held.
func (d *Daemon) applyHomeLocked(cfg *config.Config) {
	st, routes, _ := d.homeFor(cfg, d.seen, "")
	// Until now no router mattered, so none was looked for.
	looked := d.seen != nil || d.home.State != HomeOff || !cfg.WatchesRouters()
	if st.State == HomeAt && !d.seen.asked {
		// A router saved just now: how its policies are reached was
		// not asked yet. The look that follows does.
		st, routes = HomeStatus{State: HomeAway, Policies: []router.Policy{}}, nil
		looked = false
	}
	if looked {
		st.Checked = d.home.Checked
	}
	at := ""
	if st.State == HomeAt {
		at = st.Key
	}
	d.home = st
	if !looked && cfg.RouterMatters() {
		d.eng.LookingHome() // first: the device has not left
	}
	d.eng.SetHome(at, routes)
	d.keepAwayLocked(cfg)
}

// probeHome asks the network's router who it is and whether a tag on
// the packets reaches it. It returns nil and the reason when no snake
// router answered. prev is what the look before found: the same router
// not answering once or twice is still there.
func (d *Daemon) probeHome(ctx context.Context, cfg *config.Config, prev *seenRouter) (*seenRouter, string) {
	if !cfg.WatchesRouters() {
		return nil, ""
	}
	gw := d.sys.Gateway()
	if !gw.IsValid() {
		return nil, "this network has no router"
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
		if prev != nil && prev.gw == gw && prev.noAnswer+1 < HomeMisses {
			keep := *prev
			keep.noAnswer++
			return &keep, ""
		}
		return nil, "no snake router on this network: " + err.Error()
	}
	seen := &seenRouter{gw: gw, client: cl, hello: h}
	if _, ok := cfg.SavedRouter(h.Key); !ok {
		return seen, ""
	}
	// Does a DSCP value reach the router from here? Ask again with one.
	seen.asked = true
	if len(h.Info.Policies) > 0 {
		probe := h.Info.Policies[0].Tag
		if h2, err := cl.Hello(ctx, probe); err == nil && h2.Key == h.Key && h2.SeenDSCP == probe {
			seen.marking = "tag"
		} else if err != nil && prev != nil && prev.gw == gw && prev.hello.Key == h.Key && prev.marking == "tag" && prev.noTag+1 < HomeMisses {
			// The question got no answer; that does not say the tag
			// stopped arriving.
			seen.marking, seen.noTag = "tag", prev.noTag+1
		}
	}
	if seen.marking == "" && h.Info.Flows {
		seen.marking = "register"
	}
	return seen, ""
}

// homeFor works out the home state of a configuration on the network as
// seen: the status, the routes to the router's policies the device's
// policies use there, and the saved router the device is at.
func (d *Daemon) homeFor(cfg *config.Config, seen *seenRouter, problem string) (HomeStatus, map[string]engine.RouterRoute, *homeRouter) {
	st := HomeStatus{State: HomeOff, Policies: []router.Policy{}}
	if !cfg.WatchesRouters() {
		return st, nil, nil
	}
	st.State = HomeAway
	if seen == nil {
		st.Error = problem
		return st, nil, nil
	}
	cl, h, marking := seen.client, seen.hello, seen.marking
	st.Router, st.Key, st.Fingerprint, st.Version = seen.gw.String(), h.Key, router.Fingerprint(h.Key), h.Info.Version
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
	d.rememberRouter(saved.Key, cl.Addr(), h.Info.Policies)
	st.Marking = marking

	offered := map[string]router.Policy{}
	for _, p := range h.Info.Policies {
		offered[p.Name] = p
	}
	used := map[string]directSpec{}
	// The router policies the policies use on this router's network.
	routes := map[string]engine.RouterRoute{}
	missing := map[string]bool{}
	prof, _ := cfg.ProfileAt(saved.Key)
	for _, p := range cfg.Policies {
		on := cfg.On(p, prof)
		p = cfg.EffectiveIn(p, prof)
		pl := cfg.PlaceOf(p, saved.Key)
		want, key := pl.RouterPolicy, engine.RouteKey(pl.RouterPolicy, pl.RouterTunnel)
		if !on || pl.Action != config.PlaceRouterPolicy {
			continue
		}
		if _, done := routes[key]; done {
			continue
		}
		rp, ok := offered[want]
		rr := engine.RouterRoute{Name: want}
		// A tunnel the router does not let devices pick (any more): the
		// router's policy chooses, as without a pick.
		rp, name, picked := rp.Pick(pl.RouterTunnel)
		rr.TunnelName = name
		switch {
		case !ok:
			if !missing[want] {
				missing[want] = true
				st.Missing = append(st.Missing, want)
			}
		case marking == "tag" && !picked:
			rr.Mark = func(netip.AddrPort) (tag.Mark, error) { return tag.Mark{DSCP: rp.Tag}, nil }
		case marking != "":
			rr.Mark = func(dst netip.AddrPort) (tag.Mark, error) {
				// The router learns the device's address from the
				// request, which goes over IPv4.
				if !dst.Addr().Unmap().Is4() {
					return tag.Mark{}, errors.New("IPv6 connections cannot be registered with the router")
				}
				return tag.Mark{Register: func(_ context.Context, proto string, port int, to netip.AddrPort) error {
					err := cl.Register(rp.ID, proto, port, to.Addr())
					if err != nil {
						// The policy or the picked tunnel may be gone:
						// look now, not only at the next turn.
						d.lookAfterRefusal()
					}
					return err
				}}, nil
			}
		}
		routes[key] = rr
		if ok {
			used[key] = directSpec{router: saved.Key, routerName: saved.Name, policy: rp, tunnel: pl.RouterTunnel, tunnelName: name, client: cl}
		}
	}
	if marking == "" && len(routes) > 0 {
		st.Error = "the router sees neither tagged packets from this device nor can connections be registered"
	}
	if len(st.Missing) > 0 {
		st.Error = fmt.Sprintf("the router does not offer: %v", st.Missing)
	}
	return st, routes, &homeRouter{key: saved.Key, client: cl, used: used}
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
