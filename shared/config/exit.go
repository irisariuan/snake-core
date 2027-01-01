package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Exit is a named way out that policies share: which tunnels, in which order,
// and how their traffic is protected. A policy says what it catches, its exit
// where that goes, and a profile which exit a policy has while it runs
// (Profile.Exits).
//
// A policy with an exit takes nothing of its own older settings (Action to
// OtherRouters, Tunnels, KillSwitch, Country, Selection, Leak, Missing), nor
// of its folder's or the global ones: the exit says all of it, wherever the
// device is. The older settings are kept up to date from it (mirrorExits), for
// programs from before exits.
type Exit struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Kind is ExitTunnels ("" too), ExitRouter, ExitDirect or ExitBlock.
	Kind string `json:"kind,omitempty"`
	// Tunnels, Selection and Country are as a policy's. With ExitRouter they
	// are used while the router's tunnel is not usable, unless Fallback says
	// FallbackBlock.
	Tunnels   []string `json:"tunnels,omitempty"`
	Selection string   `json:"selection,omitempty"`
	Country   string   `json:"expected_country,omitempty"`
	// KillSwitch blocks instead of going out directly. An ExitBlock with it
	// blocks also while Snake is paused.
	KillSwitch bool `json:"kill_switch,omitempty"`
	Leak       Leak `json:"leak,omitzero"`
	// Router is the key of the saved router that ExitRouter hands the
	// connections to: on its network to its policy RouterPolicy ("": its own
	// rules decide), and to RouterTunnel of that (see Place); elsewhere
	// through this device's tunnel to it (Router.Tunnel).
	Router       string `json:"router,omitempty"`
	RouterPolicy string `json:"router_policy,omitempty"`
	RouterTunnel string `json:"router_tunnel,omitempty"`
	Fallback     string `json:"fallback,omitempty"`
	// Missing is what the exit uses on another device and this one lacks.
	Missing []Missing `json:"missing,omitempty"`
	// UID is the exit's identity on all of the person's devices.
	UID string `json:"uid,omitempty"`
	// OnlyHere keeps it on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
}

// Exit.Kind values.
const (
	ExitTunnels = "tunnels"
	ExitRouter  = "router"
	ExitDirect  = "direct"
	ExitBlock   = "block"
)

// DirectExit and BlockExit are always there and not in Config.Exits: their
// ids are those of their kinds.
var (
	directExit = Exit{ID: ExitDirect, Name: "Direct", Kind: ExitDirect}
	blockExit  = Exit{ID: ExitBlock, Name: "Block", Kind: ExitBlock}
)

// Exit returns the exit with this id.
func (c *Config) Exit(id string) (Exit, bool) {
	switch id {
	case ExitDirect:
		return directExit, true
	case ExitBlock:
		return blockExit, true
	}
	for _, e := range c.Exits {
		if e.ID == id && id != "" {
			return e, true
		}
	}
	return Exit{}, false
}

// ExitIn is the id of the exit the policy has while prof runs (nil: no profile
// does); "": it has none and goes by its own settings.
func (p *Policy) ExitIn(prof *Profile) string {
	if p.From != nil {
		return "" // the router it is followed from says
	}
	if prof != nil {
		if id := prof.Exits[p.ID]; id != "" {
			return id
		}
	}
	return p.Exit
}

// give puts what the exit says in place of the policy's own settings.
func (e Exit) give(p Policy) Policy {
	p.Tunnels, p.Selection, p.Country = e.Tunnels, e.Selection, e.Country
	p.Leak, p.Missing = e.Leak, e.Missing
	// "Else blocked" is also about the router's own network, where only the
	// kill switch counts.
	p.KillSwitch = Ptr(e.KillSwitch || len(e.Missing) > 0 || e.Kind == ExitRouter && e.Fallback == FallbackBlock)
	p.Via, p.ViaFallback, p.AtRouters = "", "", nil
	p.RouterPolicy, p.GroupPolicies = "", nil
	switch e.Kind {
	case ExitDirect:
		// It stays while the others are paused: a later policy with a kill
		// switch must not take its connections then.
		p.Action, p.KillSwitch = ActionDirect, Ptr(true)
	case ExitBlock:
		p.Action = ActionBlock
	case ExitRouter:
		p.Action, p.Via, p.ViaFallback = ActionVia, e.Router, e.Fallback
		at := Place{Action: PlaceRouterDecides}
		if e.RouterPolicy != "" {
			at = Place{Action: PlaceRouterPolicy, RouterPolicy: e.RouterPolicy, RouterTunnel: e.RouterTunnel}
		}
		p.AtRouters = map[string]Place{e.Router: at}
	default:
		p.Action = ActionTunnel
	}
	p.OtherRouters = Place{Action: p.Action, Via: p.Via}
	return p
}

// EffectiveIn is the policy as it routes while prof runs (nil: no profile
// does): by its exit there, else as Effective says.
func (c *Config) EffectiveIn(p Policy, prof *Profile) Policy {
	e, ok := c.Exit(p.ExitIn(prof))
	if !ok {
		return c.byLevels(p)
	}
	if !c.FolderOn(p) {
		p.Enabled = false
	}
	p = e.give(p)
	p.Leak = c.chosen(p.Leak)
	return p
}

// Ways are the policy as it routes (EffectiveIn) in each of the profiles it
// is on in, and without one where its own switch is on: one for each exit it
// has there. It is never empty.
func (c *Config) Ways(p Policy) []Policy { return c.ways(p, c.exitsOn(p, false)) }

func (c *Config) ways(p Policy, ids []exitUse) []Policy {
	out := make([]Policy, len(ids))
	for i, w := range ids {
		out[i] = c.EffectiveIn(p, w.prof)
	}
	return out
}

type exitUse struct {
	id   string
	prof *Profile // one that has it
}

// exitsOn are the exits that Ways goes by; all: also those of the profiles that it is off in.
func (c *Config) exitsOn(p Policy, all bool) []exitUse {
	var out []exitUse
	add := func(prof *Profile) {
		id := p.ExitIn(prof)
		if !slices.ContainsFunc(out, func(u exitUse) bool { return u.id == id }) {
			out = append(out, exitUse{id, prof})
		}
	}
	if p.Enabled || all {
		add(nil)
	}
	for i := range c.Profiles {
		if all || c.Profiles[i].Has(p.ID) {
			add(&c.Profiles[i])
		}
	}
	if len(out) == 0 {
		add(nil)
	}
	return out
}

// ExitsOn are the ids of the exits that Ways goes by, in its order ("": the
// policy's own settings).
func (c *Config) ExitsOn(p Policy) []string { return exitIDs(c.exitsOn(p, false)) }

// AllWays is Ways with ExitsOn, for a policy that can be turned on in any profile.
func (c *Config) AllWays(p Policy) ([]string, []Policy) {
	ids := c.exitsOn(p, true)
	return exitIDs(ids), c.ways(p, ids)
}

func exitIDs(all []exitUse) (out []string) {
	for _, u := range all {
		out = append(out, u.id)
	}
	return out
}

// dropExits takes out what names a policy that is gone, or that follows a
// router.
func (c *Config) dropExits() {
	own := map[int]bool{}
	for i := range c.Policies {
		p := &c.Policies[i]
		if p.From != nil {
			p.Exit = ""
		}
		own[p.ID] = p.From == nil
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		p.Exits = maps.Clone(p.Exits)
		maps.DeleteFunc(p.Exits, func(id int, exit string) bool { return !own[id] || exit == "" })
	}
}

// checkExits checks the exits and what names them. known are the tunnels'
// ids. The routers must have been checked.
func (c *Config) checkExits(known map[string]bool) error {
	if c.Network != nil && (c.UseExits || len(c.Exits) > 0) {
		return fmt.Errorf("a router's settings have no exits")
	}
	used := map[string]string{}
	uses := func(id, where string) error {
		if id == "" {
			return nil
		}
		if _, ok := c.Exit(id); !ok {
			return fmt.Errorf("%s: unknown exit %q", where, id)
		}
		used[id] = where
		return nil
	}
	for _, p := range c.Policies {
		if err := uses(p.Exit, fmt.Sprintf("policy %q", p.Name)); err != nil {
			return err
		}
	}
	for _, p := range c.Profiles {
		for _, id := range slices.Sorted(maps.Keys(p.Exits)) {
			if err := uses(p.Exits[id], fmt.Sprintf("profile %q", p.Name)); err != nil {
				return err
			}
		}
	}
	ids, names, uids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range c.Exits {
		e := &c.Exits[i]
		e.Name = strings.TrimSpace(e.Name)
		if e.Name == "" {
			return fmt.Errorf("an exit has no name")
		}
		where := fmt.Sprintf("exit %q", e.Name)
		switch {
		case e.ID == "" || e.ID == ExitDirect || e.ID == ExitBlock:
			return fmt.Errorf("%s: id %q is not usable", where, e.ID)
		case ids[e.ID]:
			return fmt.Errorf("%s: id %q is used twice", where, e.ID)
		case names[nameKey(e.Name)]:
			return fmt.Errorf("two exits are called %q: give one another name", e.Name)
		}
		ids[e.ID], names[nameKey(e.Name)] = true, true
		if uids[e.UID] {
			e.UID = ""
		}
		uids[e.UID] = true
		// A removed tunnel leaves the exits too.
		kept := slices.DeleteFunc(slices.Clone(e.Tunnels), func(id string) bool { return !known[id] })
		lost := len(kept) < len(e.Tunnels)
		e.Tunnels = kept
		if err := c.checkExit(where, e); err != nil {
			return err
		}
		if by := used[e.ID]; by != "" && (e.Kind == "" || e.Kind == ExitTunnels) && len(e.Tunnels) == 0 && len(e.Missing) == 0 {
			if lost {
				return fmt.Errorf("the tunnel of the exit %q was deleted, but the %s still uses it: choose another tunnel for the exit", e.Name, by)
			}
			return fmt.Errorf("%s: its exit %q has no tunnel", by, e.Name)
		}
	}
	return nil
}

func (c *Config) checkExit(where string, e *Exit) error {
	switch e.Kind {
	case "", ExitTunnels, ExitDirect, ExitBlock:
		e.Router, e.RouterPolicy, e.RouterTunnel, e.Fallback = "", "", "", ""
	case ExitRouter:
		if c.lostRouter(*e) {
			return fmt.Errorf("%s: its router is not saved", where)
		}
	default:
		return fmt.Errorf("%s: kind %q: want tunnels, router, direct or block", where, e.Kind)
	}
	if f := e.Fallback; f != "" && f != FallbackTunnels && f != FallbackBlock {
		return fmt.Errorf("%s: fallback %q: want tunnels or block", where, f)
	}
	switch e.Selection {
	case "", SelectLatency, SelectSpeed, SelectBalanced:
	case SelectPriority:
		e.Selection = ""
	default:
		return fmt.Errorf("%s: selection %q: want latency, speed or balanced, or nothing for the tunnels' order", where, e.Selection)
	}
	if e.Country = strings.ToUpper(strings.TrimSpace(e.Country)); e.Country != "" && !IsCountry(e.Country) {
		return fmt.Errorf("%s: country %q: want its code of two letters, such as JP", where, e.Country)
	}
	if err := e.Leak.checkDNS(); err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if v := e.Leak.IPv6; v != "" && v != LeakIPv6Tunnel && v != LeakIPv6Block {
		return fmt.Errorf("%s: ipv6 %q: want tunnel, block or nothing", where, v)
	}
	return checkMissing(where, e.Missing, true)
}

// KeepExits is for settings that a program sent over the settings was. One
// from before exits sends none, or those it was given with a policy's older
// settings changed: the policies it left alone keep their exits, and one it
// changed gets exits made of what it says now. One that knows exits says so
// (ExitsKnown), and is taken at its word.
func (c *Config) KeepExits(was *Config) {
	known := c.ExitsKnown
	c.ExitsKnown = false
	if known || was == nil || !was.UseExits {
		return
	}
	sent := c.UseExits
	if !sent {
		c.UseExits, c.Exits = true, was.Exits
	}
	c.Exits = slices.Clone(c.Exits)
	before := map[int]Policy{}
	for _, p := range was.Policies {
		before[p.ID] = p
	}
	changed := map[int]bool{}
	stays := map[int]bool{} // it is the policy that had the id before
	for i := range c.Policies {
		p := &c.Policies[i]
		old, ok := before[p.ID]
		if ok && !sent {
			p.Exit = old.Exit
		}
		if !ok || contents(c.olderSettings(*p)) != contents(c.olderSettings(old)) {
			p.Exit, changed[p.ID] = "", true
		}
		// Of one that goes where it went, only another identity says that it
		// is a new one: its way in a profile is not lost on a guess.
		other := p.UID != "" && old.UID != "" && p.UID != old.UID
		stays[p.ID] = ok && !other && (!changed[p.ID] || samePolicy(p, &old))
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if old, ok := was.Profile(p.ID); ok && !sent {
			p.Exits, p.Beside = old.Exits, old.Beside
		}
		p.Exits = maps.Clone(p.Exits)
		// The older settings do not say what one does that is only picked by
		// hand: there the policies keep what they had.
		_, had := was.Profile(p.ID)
		byHand := had && p.ID != c.DefaultProfile && len(p.Routers) == 0
		maps.DeleteFunc(p.Exits, func(id int, _ string) bool {
			if byHand {
				return !stays[id]
			}
			return changed[id]
		})
		if !byHand {
			continue
		}
		for id := range changed {
			if exit := before[id].Exit; stays[id] && exit != "" && p.Exits[id] == "" {
				if p.Exits == nil {
					p.Exits = map[int]string{}
				}
				p.Exits[id] = exit
			}
		}
	}
	c.routersGone(was)
}

// routersGone is for a router that a program from before exits forgot: it does
// not know of the exits that lead there. Those that nothing uses go too, and
// one that is used says that its router is missing, so that its traffic is
// refused and does not go out directly.
func (c *Config) routersGone(was *Config) {
	used := func(id string) bool {
		return slices.ContainsFunc(c.Policies, func(p Policy) bool { return p.Exit == id }) ||
			slices.ContainsFunc(c.Profiles, func(p Profile) bool { return slices.Contains(slices.Collect(maps.Values(p.Exits)), id) })
	}
	c.Exits = slices.DeleteFunc(c.Exits, func(e Exit) bool { return c.lostRouter(e) && !used(e.ID) })
	for i := range c.Exits {
		if e := &c.Exits[i]; c.lostRouter(*e) {
			r, _ := was.SavedRouter(e.Router)
			e.Missing = append(slices.Clone(e.Missing), Missing{Kind: MissingRouter, ID: e.Router, Name: cmp.Or(strings.TrimSpace(r.Name), "Router")})
		}
	}
}

// lostRouter reports whether the exit leads to a router that is not saved,
// and does not say so.
func (c *Config) lostRouter(e Exit) bool {
	if e.Kind != ExitRouter {
		return false
	}
	_, saved := c.SavedRouter(e.Router)
	return !saved && !slices.ContainsFunc(e.Missing, func(m Missing) bool { return m.Kind == MissingRouter && m.ID == e.Router })
}

// samePolicy reports whether a policy is the one that had its number before:
// an app gives the number of a deleted one to the next.
func samePolicy(a, b *Policy) bool {
	if a.UID != "" && b.UID != "" {
		return a.UID == b.UID
	}
	catches := func(p *Policy) string {
		return contents(Policy{Apps: p.Apps, ExcludeApps: p.ExcludeApps, Domains: p.Domains, ASNs: p.ASNs, CIDRs: p.CIDRs, Lists: p.Lists})
	}
	// Two that catch everything, or nothing yet, need not be the same.
	return nameKey(a.Name) == nameKey(b.Name) || catches(a) == catches(b) && catches(a) != catches(&Policy{})
}

// olderSettings are the settings of a policy that an exit replaces. What it
// does at a router that is not saved (any more) says nothing.
func (c *Config) olderSettings(p Policy) Policy {
	at := maps.Clone(p.AtRouters)
	maps.DeleteFunc(at, func(key string, _ Place) bool { _, saved := c.SavedRouter(key); return !saved })
	p.AtRouters = at
	return Policy{Action: p.Action, Via: p.Via, ViaFallback: p.ViaFallback, AtRouters: p.AtRouters, OtherRouters: p.OtherRouters,
		Tunnels: p.Tunnels, RouterPolicy: p.RouterPolicy, GroupPolicies: p.GroupPolicies, KillSwitch: p.KillSwitch,
		Country: p.Country, Selection: p.Selection, Leak: p.Leak, Missing: p.Missing}
}

// contents compares settings as they are saved: an empty list is as none.
func contents(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// placeOfProfile is the place a profile is for: away for the default one, else
// the network of the first router linked to it. One that is followed from a
// router keeps to that one.
func (c *Config) placeOfProfile(p *Profile) string {
	if (p.ID != c.DefaultProfile || p.From != nil) && len(p.Routers) > 0 {
		return p.Routers[0]
	}
	return ""
}

// automatic is ProfileAt without a pick by hand.
func (c *Config) automatic(at string) *Profile {
	auto := *c
	auto.ProfilePick = 0
	p, _ := auto.ProfileAt(at)
	return p
}

// makeExits gives each policy that has no exit yet the exits that do what its
// settings do: the same wherever the device is, as long as profiles switch by
// themselves. A profile picked by hand from then on brings the exits of the
// place it is for. A router whose network changes what a policy does without a
// profile gets one.
func (c *Config) makeExits() {
	if !c.UseExits || c.Network != nil {
		return
	}
	todo := map[int]bool{}
	for _, p := range c.Policies {
		todo[p.ID] = p.Exit == "" && p.From == nil
	}
	if !slices.Contains(slices.Collect(maps.Values(todo)), true) {
		return
	}
	c.Exits = slices.Clone(c.Exits)
	here, old := map[int]bool{}, len(c.Exits)
	for i := range c.Policies {
		p := &c.Policies[i]
		here[p.ID] = c.exitsHere[p.ID] || c.isOnlyHere(p)
	}
	c.exitsHere = nil
	// at gives the policies' exits at a place, by the policies' ids. Those
	// that have one keep what prof says.
	at := func(key string, prof *Profile) map[int]string {
		out := map[int]string{}
		for _, p := range c.Policies {
			if prof != nil && p.From == nil && prof.Exits[p.ID] != "" {
				out[p.ID] = prof.Exits[p.ID]
			} else if todo[p.ID] {
				out[p.ID] = c.takeExit(c.exitAt(p, key), here[p.ID], old)
			} else if id := p.ExitIn(prof); id != "" {
				out[p.ID] = id
			}
		}
		return out
	}
	away := at("", nil)
	defer func() {
		for i := range c.Policies {
			if p := &c.Policies[i]; todo[p.ID] {
				p.Exit = away[p.ID]
			}
		}
		// A profile says only what is other than the policy's own.
		for i := range c.Profiles {
			maps.DeleteFunc(c.Profiles[i].Exits, func(id int, exit string) bool {
				k := slices.IndexFunc(c.Policies, func(p Policy) bool { return p.ID == id })
				return k < 0 || c.Policies[k].Exit == exit
			})
		}
	}()
	type split struct {
		from  *Profile // nil: none runs there
		exits map[int]string
		keys  []string
	}
	var splits []split
	apart := func(from *Profile, exits map[int]string, key string) {
		for i := range splits {
			if splits[i].from == from && maps.Equal(splits[i].exits, exits) {
				splits[i].keys = append(splits[i].keys, key)
				return
			}
		}
		splits = append(splits, split{from, exits, []string{key}})
	}
	// Only what the policies that are on do matters for a place without a
	// profile of its own.
	on := func(m map[int]string, prof *Profile) map[int]string {
		m = maps.Clone(m)
		maps.DeleteFunc(m, func(id int, _ string) bool {
			k := slices.IndexFunc(c.Policies, func(p Policy) bool { return p.ID == id })
			return !c.On(c.Policies[k], prof)
		})
		return m
	}
	c.Profiles = slices.Clone(c.Profiles)
	own := make([]map[int]string, len(c.Profiles))
	for i := range c.Profiles {
		p := &c.Profiles[i]
		place := c.placeOfProfile(p)
		own[i] = at(place, p)
		var stay []string
		for _, key := range p.Routers {
			if m := at(key, p); key == place || p.From != nil || maps.Equal(on(m, p), on(own[i], p)) {
				stay = append(stay, key)
			} else {
				apart(p, m, key)
			}
		}
		p.Routers = stay
	}
	base := c.automatic("")
	there := away
	alone := false // away needs a profile of its own
	if i := slices.IndexFunc(c.Profiles, func(p Profile) bool { return base != nil && p.ID == base.ID }); i >= 0 {
		base = &c.Profiles[i]
		there = at("", base)
		alone = !maps.Equal(on(there, base), on(own[i], base))
	}
	for _, r := range c.Routers {
		linked := slices.ContainsFunc(c.Profiles, func(p Profile) bool { return slices.Contains(p.Routers, r.Key) }) ||
			slices.ContainsFunc(splits, func(s split) bool { return slices.Contains(s.keys, r.Key) })
		if linked {
			continue
		}
		if m := at(r.Key, base); !maps.Equal(on(m, base), on(there, base)) {
			apart(base, m, r.Key)
		}
	}
	for i := range c.Profiles {
		c.Profiles[i].Exits = own[i]
	}
	if len(splits) == 0 && !alone {
		return
	}
	var made []Profile
	add := func(name string, from *Profile, exits map[int]string, keys []string) int {
		p := Profile{ID: 1, Name: c.freeProfile(name, made), Routers: keys, Policies: []int{}, Exits: maps.Clone(exits)}
		for _, x := range slices.Concat(c.Profiles, made) {
			p.ID = max(p.ID, x.ID+1)
		}
		var of string
		if from != nil {
			of, p.OnlyHere = from.UID, from.OnlyHere
			if p.Beside = from.Beside; from.From != nil {
				p.Beside = from.ID
			}
		}
		// The person's other devices make the same profile of the same
		// settings: it is one, also when they sync.
		sum := sha256.Sum256([]byte(of + "\x00" + strings.Join(keys[:min(1, len(keys))], "")))
		p.UID = "exits-" + hex.EncodeToString(sum[:8])
		if slices.ContainsFunc(slices.Concat(c.Profiles, made), func(x Profile) bool { return x.UID == p.UID }) {
			p.UID = ""
		}
		for _, x := range c.Policies {
			// A folder that is off stays the folder's word.
			if from != nil && from.Has(x.ID) || from == nil && x.Enabled {
				p.Policies = append(p.Policies, x.ID)
			}
		}
		made = append(made, p)
		return p.ID
	}
	if alone || slices.ContainsFunc(splits, func(s split) bool { return s.from == nil }) {
		c.DefaultProfile = add("Away", base, there, nil)
	}
	for _, s := range splits {
		// In an order that does not depend on when a device saved them.
		slices.Sort(s.keys)
		r, _ := c.SavedRouter(s.keys[0])
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = "Router"
		}
		if s.from != nil && len(s.from.Routers) > 0 {
			name = s.from.Name + ", " + name
		}
		add(name, s.from, s.exits, s.keys)
	}
	c.Profiles = append(c.Profiles, made...)
}

// freeProfile is the name, with a number when a profile has it.
func (c *Config) freeProfile(name string, more []Profile) string {
	return numbered(name, func(n string) bool {
		return slices.ContainsFunc(slices.Concat(c.Profiles, more), func(p Profile) bool { return nameKey(p.Name) == nameKey(n) })
	})
}

func numbered(name string, taken func(string) bool) string {
	out := name
	for n := 2; taken(out); n++ {
		out = fmt.Sprintf("%s %d", name, n)
	}
	return out
}

// exitAt is an exit that does what the policy's own settings do at a place.
func (c *Config) exitAt(own Policy, at string) Exit {
	p := c.byLevels(own)
	pl := c.PlaceOf(p, at)
	// Encrypted DNS as it was chosen, also where the device-wide setting wins
	// over it now: that may be changed later.
	bare := *c
	bare.BlockDoT, bare.BlockDoH = "", ""
	plain := bare.byLevels(own).Leak
	if !p.Leak.OwnDoT {
		p.Leak.BlockDoT = plain.BlockDoT
	}
	if !p.Leak.OwnDoH {
		p.Leak.BlockDoH = plain.BlockDoH
	}
	e := Exit{Tunnels: p.Tunnels, Selection: p.Selection, Country: p.Country, KillSwitch: On(p.KillSwitch), Leak: p.Leak.plain(), Missing: p.Missing}
	router := func(key string, there Place) {
		e.Kind, e.Router = ExitRouter, key
		if there.Action == PlaceRouterPolicy {
			e.RouterPolicy, e.RouterTunnel = there.RouterPolicy, there.RouterTunnel
		}
		if p.Action == ActionVia && p.Via == key {
			e.Fallback = p.ViaFallback
		}
	}
	if pl.Action == ActionTunnel && len(e.Tunnels) == 0 && len(e.Missing) == 0 &&
		(p.Action != "" && p.Action != ActionTunnel || c.Mode == ModeConnected && c.usesRouter(&p)) {
		// It has no tunnel for this place and may go without: it went out
		// directly, or not at all.
		pl.Action = ActionDirect
		if e.KillSwitch {
			pl.Action = ActionBlock
		}
	}
	switch pl.Action {
	case ActionTunnel:
	case ActionVia:
		router(pl.Via, c.PlaceOf(p, pl.Via))
		e.Fallback = p.ViaFallback
	case PlaceRouterPolicy, PlaceRouterDecides:
		router(at, pl)
	default:
		e.Kind = ExitBlock
		if pl.Action == ActionDirect {
			e.Kind, e.KillSwitch = ExitDirect, false
		}
		// What only counts in a tunnel is left out.
		e.Tunnels, e.Selection, e.Country, e.Missing = nil, "", "", nil
		l := Leak{DoHCanary: e.Leak.DoHCanary, WebRTC: e.Leak.WebRTC}
		if e.Leak.OwnDoT && c.BlockDoT == BlockAlways {
			l.OwnDoT, l.BlockDoT = true, e.Leak.BlockDoT
		}
		if e.Leak.OwnDoH && c.BlockDoH == BlockAlways {
			l.OwnDoH, l.BlockDoH = true, e.Leak.BlockDoH
		}
		e.Leak = l
	}
	if e.Fallback == FallbackTunnels {
		e.Fallback = ""
	}
	if len(e.Missing) > 0 {
		// That blocks by itself, here only: other devices, which have it,
		// must not get a kill switch from it.
		e.KillSwitch = c.setKill(own)
	}
	return e
}

// plain is l with what is the same as nothing left out.
func (l Leak) plain() Leak {
	off := func(b *bool) *bool {
		if On(b) {
			return b
		}
		return nil
	}
	if l.BlockDoT == nil {
		l.OwnDoT = false
	}
	if l.BlockDoH == nil {
		l.OwnDoH = false
	}
	if !l.OwnDoT {
		l.BlockDoT = off(l.BlockDoT)
	}
	if !l.OwnDoH {
		l.BlockDoH = off(l.BlockDoH)
	}
	l.BlockQUIC, l.WebRTC = off(l.BlockQUIC), off(l.WebRTC)
	if l.DNSServer == DNSAnnounced {
		l.DNSServer = ""
	}
	if l.IPv6 == LeakIPv6Tunnel {
		l.IPv6 = ""
	}
	return l
}

// takeExit is the id of the exit that is as e, which is added when there is
// none yet. Is it for a policy that is only here, then so is the new exit,
// unless another policy takes it too: those from index made on are new.
func (c *Config) takeExit(e Exit, here bool, made int) string {
	same := func(a Exit) string {
		a.ID, a.Name, a.UID, a.OnlyHere, a.Leak = "", "", "", false, a.Leak.plain()
		if a.Kind == ExitTunnels {
			a.Kind = ""
		}
		if a.Fallback == FallbackTunnels {
			a.Fallback = ""
		}
		return contents(a)
	}
	want := same(e)
	for _, x := range []Exit{directExit, blockExit} {
		if same(x) == want {
			return x.ID
		}
	}
	found := -1
	for i, x := range c.Exits {
		if (found < 0 || !x.OnlyHere) && same(x) == want {
			if found = i; !x.OnlyHere {
				break
			}
		}
	}
	if found >= 0 {
		if !here && found >= made {
			c.Exits[found].OnlyHere = false
		}
		return c.Exits[found].ID
	}
	e.OnlyHere = here
	for n := 1; ; n++ {
		id := "e" + strconv.Itoa(n)
		if _, taken := c.Exit(id); !taken {
			e.ID = id
			break
		}
	}
	e.Name = numbered(c.exitName(e), func(n string) bool {
		return nameKey(n) == nameKey(directExit.Name) || nameKey(n) == nameKey(blockExit.Name) ||
			slices.ContainsFunc(c.Exits, func(x Exit) bool { return nameKey(x.Name) == nameKey(n) })
	})
	c.Exits = append(c.Exits, e)
	return e.ID
}

// exitName words an exit by where it goes.
func (c *Config) exitName(e Exit) string {
	missing := func(kind, id string) string {
		for _, m := range e.Missing {
			if m.Kind == kind && (id == "" || m.ID == id) {
				return m.Name
			}
		}
		return ""
	}
	name := ""
	switch e.Kind {
	case ExitDirect:
		return directExit.Name
	case ExitBlock:
		if e.KillSwitch {
			return "Block, also while paused"
		}
		return blockExit.Name
	case ExitRouter:
		r, _ := c.SavedRouter(e.Router)
		if name = strings.TrimSpace(r.Name); name == "" {
			name = missing(MissingRouter, e.Router)
		}
		if name == "" {
			name = "Router"
		}
		if e.RouterPolicy != "" {
			name += ": " + e.RouterPolicy
		}
	default:
		var names []string
		for _, id := range e.Tunnels {
			if t, ok := c.Tunnel(id); ok && strings.TrimSpace(t.Name) != "" {
				names = append(names, strings.TrimSpace(t.Name))
			}
		}
		if len(names) == 0 {
			names = append(names, missing(MissingTunnel, ""))
		}
		if name = strings.Join(names, ", "); name == "" {
			name = "Tunnel"
		}
	}
	return name
}

// mirrorExits writes the older settings of the policies that have exits, by
// what these do where profiles switch by themselves. A program from before
// exits then shows about the same, and an older helper that is put back
// starts and does not send traffic out unprotected. What differs from place to
// place and an older policy has only one of (its tunnels, its protection) is
// the one it has away, or the first place's that needs it when away does not.
// Whatever keeps traffic in at one place does so at all of them.
func (c *Config) mirrorExits() {
	if c.Network != nil {
		return
	}
	away := c.automatic("")
	for i, own := range c.Policies {
		if own.ExitIn(away) == "" {
			continue
		}
		p := c.EffectiveIn(own, away)
		e, _ := c.Exit(own.ExitIn(away))
		l := e.Leak
		kill := On(p.KillSwitch)
		missing := slices.Clone(p.Missing)
		places := map[string]Place{}
		for _, r := range c.Routers {
			prof := c.automatic(r.Key)
			if own.ExitIn(prof) == "" {
				continue
			}
			q := c.EffectiveIn(own, prof)
			pl := c.PlaceOf(q, r.Key)
			places[r.Key] = pl
			for _, m := range q.Missing {
				if !slices.Contains(missing, m) {
					missing = append(missing, m)
				}
			}
			if q.Action != ActionDirect {
				kill = kill || On(q.KillSwitch)
			}
			if pl.Action == ActionVia && q.ViaFallback == FallbackBlock {
				p.ViaFallback = FallbackBlock
			}
			if len(p.Tunnels) == 0 && !lacksTunnel(p.Missing) && len(q.Tunnels) > 0 {
				p.Tunnels, p.Selection, p.Country = q.Tunnels, q.Selection, q.Country
				if p.Action == ActionDirect || p.Action == ActionBlock {
					x, _ := c.Exit(own.ExitIn(prof))
					canary, calls := l.DoHCanary, l.WebRTC
					l = x.Leak
					l.DoHCanary, l.WebRTC = canary, calls
				}
			}
		}
		if len(places) == 0 {
			places = nil
		}
		// Said outright, or its folder's would count.
		no := func(b **bool) {
			if *b == nil {
				*b = Ptr(false)
			}
		}
		no(&l.BlockDoT)
		no(&l.BlockDoH)
		no(&l.BlockQUIC)
		no(&l.WebRTC)
		if l.DNSServer == "" {
			l.DNSServer = DNSAnnounced
		}
		if l.IPv6 == "" {
			l.IPv6 = LeakIPv6Tunnel
		}
		n := own
		n.Action, n.Via, n.ViaFallback, n.AtRouters, n.OtherRouters = p.Action, p.Via, p.ViaFallback, places, p.OtherRouters
		n.Tunnels, n.Selection, n.Country, n.KillSwitch = p.Tunnels, p.Selection, p.Country, Ptr(kill || len(missing) > 0)
		n.RouterPolicy, n.GroupPolicies, n.Leak, n.Missing = "", nil, l, missing
		if !reflect.DeepEqual(own, n) {
			c.Policies[i] = n
		}
	}
}
