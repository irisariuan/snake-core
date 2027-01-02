// Package config is the settings of a program that takes part in Snake: the
// device's own tunnels (isolated mode), its policies and the router it is
// paired with (connected mode). The client core reads all of it. The router
// takes parts: which program a connection belongs to (App, AppRule), how a DNS
// server is asked (Resolver), and what HTTPS interception does (MITM,
// ContentRule).
//
// Policies use the rule language of package match, and one match more: the app
// that opened the connection.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/choose"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// Modes.
const (
	ModeIsolated  = "isolated"  // the device runs its own tunnels
	ModeConnected = "connected" // traffic goes through the router; the client marks it
)

// Policy actions.
const (
	ActionTunnel = "tunnel" // through the first usable tunnel (the default)
	ActionDirect = "direct" // never through a tunnel
	ActionBlock  = "block"  // refuse the connection
)

// Tunnel types.
const (
	TypeWireGuard = "wireguard"
	TypeOpenVPN   = "openvpn"
	// TypeSnakey is a snakey tunnel; its conf is the JSON text of
	// package snakey's Conf (made from a server's invite).
	TypeSnakey = "snakey"
)

// Tunnel is a tunnel the device runs itself in isolated mode. The person
// adds it on the device: the router never hands out tunnel keys.
type Tunnel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"` // wireguard | openvpn | snakey
	Enabled  bool   `json:"enabled"`
	Conf     string `json:"conf"` // wg-quick style .conf, .ovpn text or snakey JSON
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// FastHop, for a snakey tunnel whose server passes its traffic on to
	// other servers: this device asks for a pass and connects to the last
	// of them itself where it is let. That server then sees the device's
	// own address, which is why it is a choice.
	FastHop bool `json:"fast_hop,omitempty"`
}

// Policy says where matching connections go. Like on the router:
//
//	destinations only        those destinations, for every app
//	apps only                the whole app
//	apps and destinations    those destinations, only from those apps
//
// Policies are evaluated top to bottom; the first match wins.
type Policy struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Exit is the id of the exit its connections take, unless the profile
	// that runs names another (Profile.Exits). "": the settings below say.
	Exit string `json:"exit,omitempty"`
	// Action is what the policy does away from saved routers: tunnel
	// (default), via (Via), direct or block. See Place.
	Action string `json:"action,omitempty"`
	// Via is the saved router's key when Action is via.
	Via string `json:"via,omitempty"`
	// ViaFallback is FallbackTunnels ("" too) or FallbackBlock: what a
	// via action does while the router's tunnel is not usable.
	ViaFallback string `json:"via_fallback,omitempty"`
	// AtRouters is what the policy does on a saved router's network, by
	// the router's key; OtherRouters at saved routers not listed there
	// (default: the router decides in connected mode, the policy's own
	// tunnels in isolated mode).
	AtRouters    map[string]Place `json:"at_routers,omitempty"`
	OtherRouters Place            `json:"other_routers,omitzero"`
	// Tunnels are the device's own tunnels, in priority order.
	Tunnels []string `json:"tunnels,omitempty"`
	// RouterPolicy names the policy of the home router that carries this
	// policy's connections while the device is at home in connected
	// mode (the router must offer it to client apps). Empty: at home
	// the connections go out as the router routes them by itself.
	RouterPolicy string `json:"router_policy,omitempty"`
	// GroupPolicies override RouterPolicy per group of saved routers:
	// group name -> the router policy to use at the routers of that
	// group. An empty name there means: at that group's routers, let
	// the router route these connections by itself.
	GroupPolicies map[string]string `json:"router_policies,omitempty"`
	// KillSwitch blocks instead of going direct when no tunnel is
	// usable. nil: as the policy's folder, else the global settings say.
	KillSwitch *bool `json:"kill_switch,omitempty"`
	// Country is the country (two letters) the policy's connections
	// must come out in: one of its tunnels known to come out elsewhere
	// is not used. "": any. A saved router's tunnel (ActionVia) is not
	// held to it.
	Country string `json:"expected_country,omitempty"`
	// Selection is how the policy chooses among its usable tunnels: ""
	// in their order, SelectLatency the one that answers fastest,
	// SelectSpeed the one with the fastest downloads, SelectBalanced the
	// best of both. The last two download a few megabytes through each
	// tunnel now and then to compare them. A
	// saved router's tunnel (ActionVia) comes first either way.
	Selection string `json:"selection,omitempty"`
	// DropMode is what a program sees of a connection the policy blocks,
	// by its drop: rules that name no type= or by its action: refused at
	// once ("", DropReject) or opened and never answered (DropPretend), as
	// on the router. Leak protection always refuses.
	DropMode string `json:"drop_mode,omitempty"`
	// Apps and ExcludeApps are app rules, see ParseApp.
	Apps        []string `json:"apps,omitempty"`
	ExcludeApps []string `json:"exclude_apps,omitempty"`
	// Domains are rule lines in the router's format, and site rules for
	// one app (see AppSite).
	Domains []string `json:"domains,omitempty"`
	ASNs    []int    `json:"asns,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
	Lists   []string `json:"lists,omitempty"` // names of rule lists merged in
	// Leak is leak protection, modelled on the router's policy options.
	Leak Leak `json:"leak,omitzero"`
	// AllTraffic makes the policy take every destination of its apps
	// (of every app when it names none), private addresses too: a home
	// network at the other end of the tunnel. Only the networks the
	// device is on now stay out, and addresses that never leave a network
	// (LinkOnly). The policy's own site rules and lists are not used
	// meanwhile (Rules); they stay saved. Policies are tried in order:
	// first in the list it works as an ordinary VPN client, last it is
	// the fallback for what no other policy took.
	AllTraffic bool `json:"all_traffic,omitempty"`
	// AllTrafficRules: with AllTraffic, the rules are used all the same:
	// they block and leave out, as those of a router's policy for all
	// traffic of its devices (see From).
	AllTrafficRules bool `json:"all_traffic_rules,omitempty"`
	// Folder is the policy's folder in the app's list, for organising
	// only: it changes no routing. The apps keep a folder's policies
	// next to each other, so the list order (which decides) reads as
	// folder by folder.
	Folder string `json:"folder,omitempty"`
	// UID is the policy's identity on all of the person's devices, for
	// apps that keep them the same (ID is a number of this device, used
	// again after a delete). "": it has none yet.
	UID string `json:"uid,omitempty"`
	// OnlyHere keeps the policy on this device, and RulesHere some of its
	// lines (onlyhere.go).
	OnlyHere  bool       `json:"only_here,omitempty"`
	RulesHere *RulesHere `json:"rules_here,omitempty"`
	// Missing is what the policy uses on another device and this one does
	// not have.
	Missing []Missing `json:"missing,omitempty"`
	// MITM is what HTTPS interception does with the connections this policy
	// takes: lines of the rule format, as package
	// snake-hiss/sitelist reads them, which count for them only. The
	// policy's own sites are not opened by themselves. Those of a policy that
	// takes nothing (TakesNothing) count for what no policy takes. Like those settings
	// they are only set on the device itself; which connections the policy
	// takes may be changed by a computer that manages this one.
	MITM []string `json:"mitm,omitempty"`
	// Content are the policy's content rules, which look at and change what
	// the connections that this policy takes are sent and answer. They open no
	// site: MITM does, and they come before what its lines do. (Those of a
	// policy that takes nothing need such lines to count.) They are only set
	// on the device itself too.
	Content []ContentRule `json:"content,omitempty"`
	// MITMHeld: those lines and rules are not used on this device. They came from
	// another one while interception was on, or it changed where a redirect:
	// rule leads (HoldRedirects), and the person has not said yet that they
	// count here too.
	MITMHeld bool `json:"mitm_held,omitempty"`
	// MITMAgreed is what is used meanwhile; nil: nothing. The app that
	// took the new ones says it, and it is only kept while they wait.
	MITMAgreed *MITMAgreed `json:"mitm_agreed,omitempty"`
	// MITMLists are the names of lists (Config.MITMLists) whose lines count
	// as if they stood behind those of MITM.
	MITMLists []string `json:"mitm_lists,omitempty"`
	// MITMAuto adds a line for each site of the policy that needs interception
	// (MITMNeeds). A line with ! still leaves a site out. It is only set on
	// the device itself too.
	MITMAuto bool `json:"mitm_auto,omitempty"`
	// From is set on a policy that a profile takes from a router it follows.
	From *Origin `json:"from,omitempty"`
	// Platform are the policy's settings that only a kind of router knows,
	// see Network.Platform.
	Platform json.RawMessage `json:"platform,omitempty"`
}

// Missing names a tunnel or saved router that a policy (or the folder or
// global settings) brought from another device needs, and this device
// lacks. While there is one, a policy never goes out directly for want of
// a tunnel: it counts as having the kill switch on (Effective), or its
// traffic would leave unprotected here without a word. A policy that hands
// its traffic to a missing router (ActionVia, at any place) keeps saying
// so, and does what ViaFallback says. The app that
// brought the policy takes an entry away once the device has the thing,
// and an editor when the person chooses something else.
type Missing struct {
	Kind string `json:"kind"` // MissingTunnel, MissingRouter or MissingChoice
	// ID is the tunnel's id on the device it came from, or the router's key.
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	Type string `json:"type,omitempty"` // of a tunnel: TypeWireGuard, ...
}

// Missing.Kind values.
const (
	MissingTunnel = "tunnel"
	MissingRouter = "router"
	// MissingChoice: the policy names no way that this device can use, for
	// example one that only a router's policy carries, on a device that is
	// not in connected mode. It has no id and name.
	MissingChoice = "choice"
)

// lacksTunnel reports whether a tunnel is among what is missing.
func lacksTunnel(list []Missing) bool {
	return slices.ContainsFunc(list, func(m Missing) bool { return m.Kind == MissingTunnel })
}

// MissingRouterName is the name of the router with this key that the policy
// lacks here; ok is false when it lacks no such router.
func (p *Policy) MissingRouterName(key string) (name string, ok bool) {
	for _, m := range p.Missing {
		if m.Kind == MissingRouter && m.ID == key {
			return m.Name, true
		}
	}
	return "", false
}

// checkMissing checks the list of a policy, or of a folder or the global
// settings, which name only tunnels.
func checkMissing(where string, list []Missing, policy bool) error {
	for _, m := range list {
		if m.Kind != MissingTunnel && (m.Kind != MissingRouter && m.Kind != MissingChoice || !policy) {
			return fmt.Errorf("%s: missing %q: want tunnel, or router or choice in a policy", where, m.Kind)
		}
		if m.Kind == MissingChoice {
			continue
		}
		if m.ID == "" || m.Name == "" {
			return fmt.Errorf("%s: what is missing needs an id and a name", where)
		}
	}
	return nil
}

// LocalNetwork reports whether a is not an address of the internet: a
// private one, or one of LinkOnly.
func LocalNetwork(a netip.Addr) bool { return ruleset.LocalNetwork(a) }

// Private reports whether a is a private address.
func Private(a netip.Addr) bool { return ruleset.Private(a) }

// LinkOnly reports whether a only means something on the network (or the
// device) itself: no tunnel can carry it anywhere.
func LinkOnly(a netip.Addr) bool { return ruleset.LinkOnly(a) }

// Places: where the device is decides what a policy does. A policy
// says it per place:
//
//   - away (on no saved router's network): Action (tunnel, via, direct,
//     block),
//   - at a saved router: AtRouters[key], else OtherRouters, which can
//     also hand the connections to that router's policy (PlaceRouterPolicy)
//     or leave them to the router (PlaceRouterDecides, the default in
//     connected mode; alone, a policy keeps its own tunnels).
//
// "via" sends the policy's connections to a saved router, which routes
// them by its own current policies: on that router's network they go
// out as they are, elsewhere through the router's Tunnel (a tunnel of
// this device that ends at the router, such as its snakey server with
// reach "all"). ViaFallback says what happens when that tunnel is not
// usable.

// Place is what a policy does at one place.
type Place struct {
	// Action is one of ActionTunnel (the policy's tunnel list),
	// ActionVia, ActionDirect, ActionBlock, PlaceRouterPolicy or
	// PlaceRouterDecides. "" at a router: as OtherRouters says.
	Action string `json:"action,omitempty"`
	// Via is the saved router's key for ActionVia.
	Via string `json:"via,omitempty"`
	// RouterPolicy names the router's policy for PlaceRouterPolicy.
	RouterPolicy string `json:"router_policy,omitempty"`
	// RouterTunnel is the tunnel of RouterPolicy these connections use, by
	// its id at the router, one the router lets devices pick. "": the one
	// the router's policy uses, as also when the pick is not offered (any
	// more).
	RouterTunnel string `json:"router_tunnel,omitempty"`
}

// Place actions beyond the plain ones.
const (
	// ActionRouter is a verdict's action for PlaceRouterPolicy.
	ActionRouter       = "router"
	ActionVia          = "via"            // hand to a saved router, which routes by its own rules
	PlaceRouterPolicy  = "router_policy"  // at a router: its policy RouterPolicy carries the connections
	PlaceRouterDecides = "router_decides" // at a router: out unmarked, the router's rules apply
)

// ViaFallback values.
const (
	FallbackTunnels = "tunnels" // the policy's own tunnels (then its kill switch)
	FallbackBlock   = "block"

	// Policy.DropMode.
	DropReject  = "reject"
	DropPretend = "pretend"
)

// WatchesRouters reports whether the device looks for its saved routers
// on every network: in connected mode, and alone (isolated mode) as soon
// as a router is saved. A policy can say something about that router only
// after its policies were seen, so it does not wait for one that does.
func (c *Config) WatchesRouters() bool {
	return len(c.Routers) > 0 || c.RouterMatters()
}

// RouterMatters reports whether being on a saved router's network can
// change where connections go: in connected mode, when a policy hands
// connections to a router (which it must recognise to stop tunnelling to
// it once on its network) or says what it does at one, or when a profile
// is linked to one.
func (c *Config) RouterMatters() bool {
	if c.Mode == ModeConnected {
		return true
	}
	for _, e := range c.Exits {
		if e.Kind == ExitRouter {
			return true
		}
	}
	if c.asksNetwork() {
		return true
	}
	for _, p := range c.Policies {
		if p.Exit != "" {
			continue // its older settings say the same, for every place
		}
		if p.Action == ActionVia || p.OtherRouters.Action != "" {
			return true
		}
		for _, pl := range p.AtRouters {
			if pl.Action != "" {
				return true
			}
		}
	}
	// A profile linked to a router switches on that router's network.
	for _, p := range c.Profiles {
		if len(p.Routers) > 0 {
			return true
		}
	}
	return false
}

// At is the place a policy's action is decided for: "" away, else the
// key of the saved router whose network the device is on.
func (c *Config) PlaceOf(p Policy, at string) Place {
	if at == "" {
		pl := Place{Action: p.Action, Via: p.Via}
		if pl.Action == "" {
			pl.Action = ActionTunnel
		}
		return pl
	}
	pl := p.AtRouters[at]
	if pl.Action == "" {
		pl = p.OtherRouters
	}
	if pl.Action == "" && p.Action != "" && p.Action != ActionTunnel {
		// Unset: direct, block and via policies do the same as away;
		// tunnel policies leave it to the router (as connected mode
		// always did).
		pl = Place{Action: p.Action, Via: p.Via}
	}
	if pl.Action == "" && c.Mode == ModeIsolated {
		// Alone: a policy that says nothing about this router keeps its
		// own tunnels.
		return Place{Action: ActionTunnel}
	}
	if pl.Action == "" || (pl.Action == ActionVia && pl.Via == at) {
		// Handing it to the router whose network this is: the
		// router routes it.
		return Place{Action: PlaceRouterDecides}
	}
	return pl
}

// Leak protection of a policy. It covers the policy's apps (every app
// when the policy names none), as the router's covers the policy's
// devices, and applies while the policy sends traffic through a tunnel.
//
// Every field may be left unset: a policy's unset field takes its
// folder's, an unset folder field the global settings', and an unset
// global field is off ("policy settings > folder settings > global
// settings").
type Leak struct {
	// DNSServer is the resolver asked through the tunnel for the
	// policy's names, instead of the one the tunnel's server announced.
	// DNSAnnounced says so explicitly (to undo a folder's or the
	// global server).
	DNSServer string `json:"dns_server,omitempty"`
	// DNSProtocol is how DNSServer is asked: DNSOverTLS, DNSOverHTTPS,
	// or DNSPlain ("" is the same). DNSTLSName is the name on the
	// server's certificate, needed unless the server is a well-known one
	// (ResolverNames), and DNSDoHPath the path of DNS over HTTPS ("":
	// /dns-query). The three belong to DNSServer: they are set beside it
	// and inherited with it, never alone.
	DNSProtocol string `json:"dns_protocol,omitempty"`
	DNSTLSName  string `json:"dns_tls_name,omitempty"`
	DNSDoHPath  string `json:"dns_doh_path,omitempty"`
	BlockDoT    *bool  `json:"block_dot,omitempty"` // refuse DNS over TLS and QUIC (port 853)
	BlockDoH    *bool  `json:"block_doh,omitempty"` // refuse well-known DNS-over-HTTPS resolvers (port 443)
	// OwnDoT and OwnDoH: BlockDoT / BlockDoH wins over the device-wide
	// mode (Config.BlockDoT, BlockDoH) too. Without it BlockAlways and
	// BlockNever win, as they did before there was a choice: apps set it
	// when the person chooses for this policy or folder, not for the
	// values a new policy starts with. It goes with its value and means
	// nothing in the global settings. Like all leak protection a block
	// covers connections of a policy that uses a tunnel; past BlockNever,
	// a policy that does not refuses nothing.
	OwnDoT bool `json:"own_dot,omitempty"`
	OwnDoH bool `json:"own_doh,omitempty"`
	// DoHCanary is Config.DoHCanary for this policy's lookups. Not used
	// in the global settings.
	DoHCanary *bool `json:"doh_canary,omitempty"`
	BlockQUIC *bool `json:"block_quic,omitempty"` // refuse QUIC (UDP 443): browsers fall back to TCP
	// WebRTC has the calls (WebRTC) an app begins while it is connected
	// to the policy's sites go the policy's way, though no rule names where
	// they go.
	WebRTC *bool `json:"webrtc,omitempty"`
	// IPv6 is LeakIPv6Tunnel (through the tunnel where it can carry it)
	// or LeakIPv6Block (refuse every IPv6 connection); "" inherits.
	IPv6 string `json:"ipv6,omitempty"`
}

// Leak IPv6 modes and the announced-resolver word.
const (
	LeakIPv6Tunnel = "tunnel"
	LeakIPv6Block  = "block"
	DNSAnnounced   = "announced"
)

// dns is how the DNS server of these settings is asked.
func (l Leak) dns() DNS {
	return DNS{Server: l.DNSServer, Protocol: l.DNSProtocol, TLSName: l.DNSTLSName, Path: l.DNSDoHPath}
}

// Encrypted is the server to ask when it is asked encrypted, else the
// zero Resolver.
func (l Leak) Encrypted() Resolver { return l.dns().Encrypted() }

// checkDNS checks the settings of one level (they are inherited
// together).
func (l Leak) checkDNS() error {
	if d := l.DNSServer; d != "" && d != DNSAnnounced {
		if _, err := netip.ParseAddr(d); err != nil {
			return fmt.Errorf("DNS server %q is not an address", d)
		}
	}
	return l.dns().Check()
}

// On reports a setting that may be unset (unset: off).
func On(b *bool) bool { return b != nil && *b }

// Ptr returns a pointer to v, for settings in literals.
func Ptr[T any](v T) *T { return &v }

// over returns the policy's own value, else the inherited one.
func over[T comparable](own, inherited T) T {
	var zero T
	if own != zero {
		return own
	}
	return inherited
}

// Over layers l on top of base: l's set fields win.
func (l Leak) Over(base Leak) Leak {
	if l.BlockDoT == nil {
		l.OwnDoT = base.OwnDoT
	}
	if l.BlockDoH == nil {
		l.OwnDoH = base.OwnDoH
	}
	dns := l
	if l.DNSServer == "" {
		dns = base
	}
	return Leak{
		OwnDoT:    l.OwnDoT,
		OwnDoH:    l.OwnDoH,
		DoHCanary: over(l.DoHCanary, base.DoHCanary),
		DNSServer: dns.DNSServer, DNSProtocol: dns.DNSProtocol, DNSTLSName: dns.DNSTLSName, DNSDoHPath: dns.DNSDoHPath,
		BlockDoT:  over(l.BlockDoT, base.BlockDoT),
		BlockDoH:  over(l.BlockDoH, base.BlockDoH),
		BlockQUIC: over(l.BlockQUIC, base.BlockQUIC),
		WebRTC:    over(l.WebRTC, base.WebRTC),
		IPv6:      over(l.IPv6, base.IPv6),
	}
}

// Server is the resolver address to ask, or "" for the announced one.
func (l Leak) Server() string {
	if l.DNSServer == DNSAnnounced {
		return ""
	}
	return l.DNSServer
}

// Settings are what the global settings and a folder give the policies
// under them, each field unless the level below sets it.
type Settings struct {
	// Tunnels are used by a tunnel policy that chooses none of its own.
	Tunnels    []string `json:"tunnels,omitempty"`
	KillSwitch *bool    `json:"kill_switch,omitempty"`
	Leak       Leak     `json:"leak,omitzero"`
	// Missing are the tunnels of these settings that this device lacks. They
	// go with Tunnels: a level that names a tunnel, here or not, takes
	// neither from the level above.
	Missing []Missing `json:"missing,omitempty"`
}

// Folder groups policies in the app's list. Its settings fill in what
// its policies leave unset; Off turns all of its policies off.
type Folder struct {
	Name string `json:"name"`
	Off  bool   `json:"off,omitempty"`
	// Parent is the folder this one is in ("" for none). A folder's
	// policies inherit from it, then from its parent, and so on, then
	// from the global settings; a folder that is off turns off all
	// that is in it.
	Parent string `json:"parent,omitempty"`
	// At places a folder that holds no policies (nor folders with
	// policies) in the list: how many policies come before it. Apps
	// keep it up to date; it does not change routing.
	At *int `json:"at,omitempty"`
	// From is set on the folder of the policies that a profile takes from a
	// router it follows. It holds those and nothing else, and its settings
	// are empty: the policies say everything themselves. Its switch, its
	// name and its place are the person's.
	From *Origin `json:"from,omitempty"`
	// OnlyHere keeps it, and what is in it, on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
	Settings
}

// folderChain lists the folder named name and the folders it is in,
// innermost first. A loop or a missing folder ends the chain.
func (c *Config) folderChain(name string) []Folder {
	var chain []Folder
	seen := map[string]bool{}
	for name != "" && !seen[name] {
		seen[name] = true
		found := false
		for _, f := range c.Folders {
			if f.Name == name {
				chain = append(chain, f)
				name = f.Parent
				found = true
				break
			}
		}
		if !found {
			break
		}
	}
	return chain
}

// chosen is l without the encrypted DNS values that a device-wide
// BlockAlways or BlockNever wins over: they count as unset.
func (c *Config) chosen(l Leak) Leak {
	wins := func(mode string) bool { return mode == BlockAlways || mode == BlockNever }
	if wins(c.BlockDoT) && !l.OwnDoT {
		l.BlockDoT = nil
	}
	if wins(c.BlockDoH) && !l.OwnDoH {
		l.BlockDoH = nil
	}
	return l
}

// Effective is the policy as it routes: its unset settings filled in
// from its folder, then from the folders that folder is in (innermost
// first), then from the global settings; and turned off with any of
// those folders. A policy with an exit (Policy.Exit) takes that instead.
// While a profile runs, EffectiveIn says what counts.
func (c *Config) Effective(p Policy) Policy { return c.EffectiveIn(p, nil) }

// byLevels is Effective for a policy without an exit.
func (c *Config) byLevels(p Policy) Policy {
	base := c.Global
	base.Leak.OwnDoT, base.Leak.OwnDoH, base.Leak.DoHCanary = false, false, nil
	base.Leak = c.chosen(base.Leak)
	chain := c.folderChain(p.Folder)
	for i := len(chain) - 1; i >= 0; i-- {
		f := chain[i]
		if f.Off {
			p.Enabled = false
		}
		tunnels, missing := f.Tunnels, f.Missing
		if len(tunnels) == 0 && !lacksTunnel(missing) {
			tunnels, missing = base.Tunnels, base.Missing
		}
		base = Settings{
			Tunnels: tunnels,
			Missing: missing,
			Leak:    c.chosen(f.Leak).Over(base.Leak),
		}
	}
	if len(p.Tunnels) == 0 && !lacksTunnel(p.Missing) {
		p.Tunnels = base.Tunnels
		p.Missing = slices.Concat(p.Missing, base.Missing)
	}
	p.KillSwitch = Ptr(c.setKill(p) || len(p.Missing) > 0)
	p.Leak = c.chosen(p.Leak).Over(base.Leak)
	return p
}

// setKill is the kill switch as the policy or a level above it says, without
// what is missing on this device.
func (c *Config) setKill(p Policy) bool {
	kill := p.KillSwitch
	for _, f := range c.folderChain(p.Folder) {
		kill = over(kill, f.KillSwitch)
	}
	return On(over(kill, c.Global.KillSwitch))
}

// How a policy chooses among its tunnels (Policy.Selection).
// SelectPriority is the router's word for the tunnels' order.
const (
	SelectLatency  = choose.Latency
	SelectSpeed    = choose.Speed
	SelectBalanced = choose.Balanced
	SelectPriority = choose.Priority
)

// Measured reports whether the policy goes by what its tunnels measure, and
// MeasuresSpeed whether that takes downloads.
func (p Policy) Measured() bool { return p.Selection == SelectLatency || p.MeasuresSpeed() }
func (p Policy) MeasuresSpeed() bool {
	return p.Selection == SelectSpeed || p.Selection == SelectBalanced
}

// IsCountry reports whether s is written like a country's code: two
// capital letters.
func IsCountry(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// RuleList is a named, reusable set of rules, as on the router.
type RuleList struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Source      string   `json:"source,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	ASNs        []int    `json:"asns,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
	From        *Origin  `json:"from,omitempty"`
	// OnlyHere keeps it on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
}

// Router is a saved router of connected mode. The device works with a
// router when the network's router proves it holds a saved key. Nothing
// secret is kept: the router gives the app no token and no tunnel
// settings.
type Router struct {
	Key  string `json:"key"`            // the router's public key, base64
	Name string `json:"name,omitempty"` // shown in the app
	Port int    `json:"port,omitempty"` // of the router's snake API; 0: 8444
	// Group is the router's one group (for example Home, Office): a
	// label, like Tags, that changes no routing.
	Group string `json:"group,omitempty"`
	// Tags are free labels for finding routers; they change no routing.
	Tags []string `json:"tags,omitempty"`
	// Tunnel is this device's tunnel that ends at the router, for
	// policies that hand their connections to it (ActionVia) away from
	// its network.
	Tunnel string `json:"tunnel,omitempty"`
	// Policies is the older form of the policies' AtRouters choices
	// (policy id -> router policy); Validate moves it there.
	Policies map[int]string `json:"policies,omitempty"`
	// Offered are the names of the policies the router offered when the
	// app last saw it, so they can be picked away from that router.
	Offered []string `json:"offered,omitempty"`
}

// RouterPolicyFor is the router policy this policy uses at a router of
// the given group: the group's own choice, else RouterPolicy.
func (p *Policy) RouterPolicyFor(group string) string {
	if name, ok := p.GroupPolicies[group]; ok {
		return name
	}
	return p.RouterPolicy
}

// usesRouter reports whether a saved router's policy carries the policy
// somewhere.
func (c *Config) usesRouter(p *Policy) bool {
	if p.RouterPolicy != "" || p.OtherRouters.Action == PlaceRouterPolicy {
		return true
	}
	for _, name := range p.GroupPolicies {
		if name != "" {
			return true
		}
	}
	for _, pl := range p.AtRouters {
		if pl.Action == PlaceRouterPolicy {
			return true
		}
	}
	return false
}

// movePoliciesToRouters turns the older choices (a policy's
// router_policy and router_policies by group, then a router's
// policies by policy id) into the policies' AtRouters, then forgets
// them.
func (c *Config) movePoliciesToRouters() {
	for i := range c.Policies {
		p := &c.Policies[i]
		for _, r := range c.Routers {
			// A router's own list is written by apps of the version
			// before places: it is the latest word for that router.
			name, ok := r.Policies[p.ID]
			if !ok && len(r.Policies) > 0 {
				// The list leaves this policy to the router.
				if pl, set := p.AtRouters[r.Key]; set && pl.Action == PlaceRouterPolicy {
					delete(p.AtRouters, r.Key)
				}
				continue
			}
			if !ok {
				if _, done := p.AtRouters[r.Key]; done {
					continue
				}
				name = p.RouterPolicyFor(r.Group)
			}
			if name == "" {
				if pl, set := p.AtRouters[r.Key]; set && pl.Action == PlaceRouterPolicy {
					delete(p.AtRouters, r.Key)
				}
				continue
			}
			if p.AtRouters == nil {
				p.AtRouters = map[string]Place{}
			}
			p.AtRouters[r.Key] = Place{Action: PlaceRouterPolicy, RouterPolicy: name}
		}
	}
	for i := range c.Routers {
		c.Routers[i].Policies = nil
	}
	if len(c.Routers) == 0 {
		return // keep them until a router is saved
	}
	for i := range c.Policies {
		c.Policies[i].RouterPolicy = ""
		c.Policies[i].GroupPolicies = nil
	}
}

// SavedRouter finds the saved router with this key.
func (c *Config) SavedRouter(key string) (Router, bool) {
	for _, r := range c.Routers {
		if r.Key == key {
			return r, true
		}
	}
	return Router{}, false
}

// RouterPorts are the API ports to look for a saved router on, the
// default first.
func (c *Config) RouterPorts() []int {
	ports := []int{DefaultRouterPort}
	if c.RouterPort != 0 {
		ports = []int{c.RouterPort}
	}
	for _, r := range c.Routers {
		if p := r.APIPort(); !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

// DefaultRouterPort is the router's snake API port unless changed there.
const DefaultRouterPort = 8444

// APIPort is the port of the router's snake API.
func (r *Router) APIPort() int {
	if r == nil || r.Port == 0 {
		return DefaultRouterPort
	}
	return r.Port
}

// Config is the whole client configuration.
type Config struct {
	Version   int        `json:"version"`
	Mode      string     `json:"mode"`
	Tunnels   []Tunnel   `json:"tunnels"`
	Policies  []Policy   `json:"policies"`
	RuleLists []RuleList `json:"rule_lists"`
	// MITMLists are lists of lines for sites that policies can share.
	MITMLists []MITMList `json:"mitm_lists,omitempty"`
	// Routers are the saved routers of connected mode.
	Routers []Router `json:"routers,omitempty"`
	// RouterPort is where to look for a router that is not saved yet
	// (0: DefaultRouterPort).
	RouterPort int `json:"router_port,omitempty"`
	// Router is the one saved router of older versions. Validate moves
	// it into Routers (group "Home").
	Router *Router `json:"router,omitempty"`
	// BlockDoT and BlockDoH are the device-wide switches of encrypted
	// DNS, as the router's settings: BlockPolicy ("" too: each policy's
	// leak protection decides), BlockAlways (for every app) or
	// BlockNever (refused for none). A policy that chose for itself
	// (Leak.OwnDoT, OwnDoH) wins over both. Refused, programs fall back
	// to plain DNS, which the helper answers itself.
	BlockDoT string `json:"block_dot,omitempty"`
	BlockDoH string `json:"block_doh,omitempty"`
	// DoHCanary answers the canary names (Firefox's
	// use-application-dns.net, iCloud Private Relay's mask domains) with
	// "no such name", which makes them turn their own encrypted DNS off.
	// nil: on, as on the router. A policy may choose otherwise
	// (Leak.DoHCanary).
	DoHCanary *bool `json:"doh_canary,omitempty"`
	// DNSLists are the servers and names those two and DoHCanary are about.
	DNSLists DNSLists `json:"dns_lists,omitzero"`
	// SniffSNI has a connection to port 443 whose address was not looked
	// up here (a program that asks its own encrypted DNS server) go by the
	// server name it begins with, over TLS and QUIC. Such a connection is
	// answered before it is known whether the site can be reached.
	SniffSNI bool `json:"sniff_sni,omitempty"`
	// MITM is HTTPS interception on this device.
	MITM MITM `json:"mitm,omitzero"`
	// QuotedSites is true once the values in lines for sites (MITM.SiteRules,
	// Policy.MITM) have quotation marks where they need them. A file without
	// it is from before: Load writes its lines the new way. Validate sets it
	// when there are any.
	QuotedSites bool `json:"quoted_sites,omitempty"`
	// NamedStars is the same for "*" and "**" in such lines, those of MITMLists
	// too, which meant one thing before (sitelist.UpgradeStars). Validate sets
	// it when a line has one.
	NamedStars bool `json:"named_stars,omitempty"`
	// Extensions are the scripts that extension: rules call.
	Extensions []Extension `json:"extensions,omitempty"`
	// OtherDNS is the tunnel (id) that asks the name lookups no policy
	// takes; "" asks them directly. In connected mode it is used away
	// from saved routers only. On macOS
	// apps look names up through a system service, so a policy with
	// app rules only never sees its apps' lookups: this keeps them off
	// the local network. When the tunnel cannot ask, lookups go direct.
	OtherDNS string `json:"other_dns,omitempty"`
	// Global settings fill in what folders and policies leave unset.
	Global Settings `json:"global,omitzero"`
	// Exits are the ways out that policies share; see Exit.
	Exits []Exit `json:"exits,omitempty"`
	// UseExits: every policy goes by an exit. Validate makes them for those
	// that have none, of their settings, without changing where they go.
	UseExits bool `json:"use_exits,omitempty"`
	// ExitsKnown is sent by a program that shows and changes exits, with
	// the settings it changed (KeepExits). It is never saved.
	ExitsKnown bool `json:"exits_known,omitempty"`
	// OnlyHereKnown is sent the same way by one that knows what is only on
	// this device (KeepOnlyHere).
	OnlyHereKnown bool `json:"only_here_known,omitempty"`
	// exitsHere are policies whose exit was only here and is made anew.
	exitsHere map[int]bool
	// Folders organise the policy list and carry settings for their
	// policies.
	Folders []Folder `json:"folders,omitempty"`
	// Profiles are named sets of the policies above; see Profile. None:
	// every policy runs, as before profiles.
	Profiles []Profile `json:"profiles,omitempty"`
	// DefaultProfile (id) runs away from the routers linked to a profile.
	// 0: every policy runs there.
	DefaultProfile int `json:"default_profile,omitempty"`
	// ProfilePick (id) is the profile picked by hand: it runs everywhere
	// until the pick is cleared (0: switch by router).
	ProfilePick int `json:"profile_pick,omitempty"`
	// ProfileSwitches is true once a policy's on/off belongs to each
	// profile (Profile.Policies is the set that is on in it). A config
	// without it comes from an older app, where a policy ran only when
	// its own switch was on and its profile used it: Validate drops the
	// policies that are switched off from every profile, which keeps
	// what runs the same, and sets it.
	ProfileSwitches bool `json:"profile_switches,omitempty"`
	// Network is set in the settings of a router only.
	Network *Network `json:"network,omitempty"`
}

// Device-wide encrypted DNS modes.
const (
	BlockPolicy = "policy"
	BlockAlways = "always"
	BlockNever  = "never"
)

// CanaryOn reports whether the canary names are answered "no such name".
func (c *Config) CanaryOn() bool { return c.DoHCanary == nil || *c.DoHCanary }

// OldRouterGroup is the group a router saved by an older version gets.
const OldRouterGroup = "Home"

// Default is an empty isolated configuration.
func Default() *Config { return &Config{Version: 1, Mode: ModeIsolated} }

// Load reads a configuration file; a missing file gives Default.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// A file from before names had to differ keeps working.
	c.RenameDuplicateTunnels()
	c.upgradeSiteLines()
	c.upgradeStars()
	if err := c.validateFor(func(kind, text string) bool { return true }); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// TypeLabel is how a tunnel type is written for people.
func TypeLabel(typ string) string {
	switch typ {
	case TypeWireGuard:
		return "WireGuard"
	case TypeOpenVPN:
		return "OpenVPN"
	case TypeSnakey:
		return "Snakey"
	}
	return typ
}

// Label is how a tunnel is shown and mentioned: "Name (Type)".
func (t Tunnel) Label() string {
	return t.Name + " (" + TypeLabel(t.Type) + ")"
}

// nameKey compares tunnel names: case and surrounding spaces do not
// make two names different.
func nameKey(n string) string { return strings.ToLower(strings.TrimSpace(n)) }

// RenameDuplicateTunnels gives a tunnel whose name another tunnel of
// the same type already has a number ("Tokyo 2"), so no two tunnels of
// one type share a name.
func (c *Config) RenameDuplicateTunnels() {
	taken := map[string]bool{}
	for _, t := range c.Tunnels {
		taken[t.Type+"\x00"+nameKey(t.Name)] = false
	}
	for i, t := range c.Tunnels {
		key := t.Type + "\x00" + nameKey(t.Name)
		if !taken[key] || nameKey(t.Name) == "" {
			taken[key] = true
			continue
		}
		for n := 2; ; n++ {
			name := fmt.Sprintf("%s %d", strings.TrimSpace(t.Name), n)
			k := t.Type + "\x00" + nameKey(name)
			if _, used := taken[k]; !used {
				c.Tunnels[i].Name = name
				taken[k] = true
				break
			}
		}
	}
}

// Save writes the configuration atomically, readable by its owner only
// (it holds tunnel keys).
func (c *Config) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snake-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Tunnel returns the device's tunnel with this id.
func (c *Config) Tunnel(id string) (Tunnel, bool) {
	for _, t := range c.Tunnels {
		if t.ID == id {
			return t, true
		}
	}
	return Tunnel{}, false
}

// List returns the rule list with this name.
func (c *Config) List(name string) (RuleList, bool) {
	for _, l := range c.RuleLists {
		if l.Name == name {
			return l, true
		}
	}
	return RuleList{}, false
}

// Rules returns a policy's own rules merged with its lists': the ones it
// goes by. None while it takes all traffic (but for AllTrafficRules): they
// are saved, not used. A policy in Hiss has none of these: see HissTexts.
func (c *Config) Rules(p Policy) (domains []string, asns []int, cidrs []string) {
	if p.AllTraffic && !p.AllTrafficRules {
		return nil, nil, nil
	}
	return c.SavedRules(p)
}

// SavedRules are Rules whether they are used now or not.
func (c *Config) SavedRules(p Policy) (domains []string, asns []int, cidrs []string) {
	if IsHiss(p.Domains) {
		return
	}
	domains = append(domains, p.Domains...)
	asns = append(asns, p.ASNs...)
	cidrs = append(cidrs, p.CIDRs...)
	for _, n := range p.Lists {
		if l, ok := c.List(n); ok {
			domains = append(domains, l.Domains...)
			asns = append(asns, l.ASNs...)
			cidrs = append(cidrs, l.CIDRs...)
		}
	}
	return
}

// Validate reports the first problem that makes the configuration
// unusable.
func (c *Config) Validate() error { return c.validateFor(allNew) }

// hadText says whether a text in Hiss stood there before, of a kind of place. The
// same text in another kind can be wrong only there.
type hadText func(kind, text string) bool

const (
	hadRules = "rules" // of a policy
	hadTab   = "tab"
	hadList  = "list"
	hadAll   = "all" // a policy's rules with its lists, which count together
)

func allNew(kind, text string) bool { return false }

// ValidateAfter is Validate for a change of was. A new version of Snake can find a
// mistake in rules in Hiss that an older one took. A text that is as it was stays,
// instead of keeping all the settings from being used or changed: its policy blocks
// what it is for (decide.New), and a MITM tab opens nothing (package intercept),
// until the person corrects it.
func (c *Config) ValidateAfter(was *Config) error {
	type place struct{ kind, text string }
	had := map[place]bool{}
	for _, l := range was.RuleLists {
		had[place{hadList, hissText(l.Domains)}] = true
	}
	for _, p := range was.Policies {
		had[place{hadTab, hissText(p.MITM)}] = true
		p = was.Effective(p)
		had[place{hadRules, hissText(p.Domains)}], had[place{hadAll, was.HissRules(p)}] = true, true
	}
	return c.validateFor(func(kind, text string) bool { return had[place{kind, text}] })
}

func hissText(lines []string) string { return strings.Join(lines, "\n") }

// HissRules are a policy's rules with its lists.
func (c *Config) HissRules(p Policy) string {
	out := hissText(p.Domains)
	for _, n := range p.Lists {
		l, _ := c.List(n)
		out += "\x00" + hissText(l.Domains)
	}
	return out
}

func (c *Config) validateFor(had hadText) error {
	if err := c.refuseNetwork(); err != nil {
		return err
	}
	return c.validate(had)
}

// validate checks all that a router's settings have too. had says whether rules in
// Hiss were taken before.
func (c *Config) validate(had hadText) error {
	if err := CheckExtensions(c.Extensions); err != nil {
		return err
	}
	// A removed tunnel no longer asks the other lookups: they go direct.
	if c.OtherDNS != "" {
		if _, ok := c.Tunnel(c.OtherDNS); !ok {
			c.OtherDNS = ""
		}
	}
	switch c.Mode {
	case "":
		c.Mode = ModeIsolated
	case ModeIsolated, ModeConnected:
	default:
		return fmt.Errorf("mode %q: want isolated or connected", c.Mode)
	}
	if c.Router != nil {
		if c.RouterPort == 0 {
			c.RouterPort = c.Router.Port
		}
		if c.Router.Key != "" {
			if _, ok := c.SavedRouter(c.Router.Key); !ok {
				r := *c.Router
				if r.Group == "" {
					r.Group = OldRouterGroup
				}
				c.Routers = append(c.Routers, r)
			}
		}
		c.Router = nil
	}
	keys := map[string]bool{}
	for i, r := range c.Routers {
		if r.Key == "" {
			return fmt.Errorf("saved router %d has no key", i+1)
		}
		if keys[r.Key] {
			return fmt.Errorf("the router %q is saved twice", r.Name)
		}
		keys[r.Key] = true
		if r.Port < 0 || r.Port > 65535 {
			return fmt.Errorf("router %q: port %d", r.Name, r.Port)
		}
		c.Routers[i].Group = strings.TrimSpace(r.Group)
	}
	c.movePoliciesToRouters()
	for _, m := range []string{c.BlockDoT, c.BlockDoH} {
		if m != "" && m != BlockPolicy && m != BlockAlways && m != BlockNever {
			return fmt.Errorf("encrypted DNS %q: want policy, always or never", m)
		}
	}
	if err := c.DNSLists.validate(); err != nil {
		return err
	}
	if c.Network == nil {
		// A device has the policies' own lines alone.
		c.MITM.Domains, c.MITM.SiteRules = nil, nil
	}
	if err := c.MITM.Validate(); err != nil {
		return err
	}
	ids := map[string]bool{}
	names := map[string]bool{}
	for _, t := range c.Tunnels {
		key := t.Type + "\x00" + nameKey(t.Name)
		// A router tells its tunnels apart by their ids.
		if names[key] && nameKey(t.Name) != "" && c.Network == nil {
			return fmt.Errorf("two tunnels are called %s: give one another name", Tunnel{Name: strings.TrimSpace(t.Name), Type: t.Type}.Label())
		}
		names[key] = true
		if t.ID == "" || strings.ContainsAny(t.ID, " \t/") {
			return fmt.Errorf("tunnel id %q is not usable", t.ID)
		}
		if ids[t.ID] {
			return fmt.Errorf("tunnel id %q is used twice", t.ID)
		}
		ids[t.ID] = true
		if t.Type != TypeWireGuard && t.Type != TypeOpenVPN && t.Type != TypeSnakey {
			return fmt.Errorf("tunnel %s: type %q: want wireguard, openvpn or snakey", t.ID, t.Type)
		}
	}
	if c.Network != nil {
		for _, t := range c.Network.Tunnels {
			if t == "" || ids[t] {
				return fmt.Errorf("tunnel id %q is not usable", t)
			}
			ids[t] = true
		}
	}
	// A removed tunnel leaves the settings and policies that used it,
	// as it leaves routers below: removing the tunnel is the person's
	// word that it is gone. A policy left with no tunnel says so below.
	keep := func(list []string) ([]string, []string) {
		out := list[:0:0]
		var gone []string
		for _, id := range list {
			if ids[id] {
				out = append(out, id)
			} else {
				gone = append(gone, id)
			}
		}
		if len(gone) == 0 {
			return list, nil
		}
		return out, gone
	}
	c.Global.Tunnels, _ = keep(c.Global.Tunnels)
	for i := range c.Folders {
		c.Folders[i].Tunnels, _ = keep(c.Folders[i].Tunnels)
	}
	lostTunnel := map[int][]string{}
	for i := range c.Policies {
		kept, lost := keep(c.Policies[i].Tunnels)
		if len(lost) > 0 && c.Network != nil {
			// A router's program takes a removed tunnel out itself.
			return fmt.Errorf("policy %q: unknown tunnel %q", c.Policies[i].Name, lost[0])
		}
		c.Policies[i].Tunnels = kept
		lostTunnel[c.Policies[i].ID] = lost
	}
	// A removed tunnel leaves the routers that ended at it: removing the
	// tunnel is the person's word that it is gone.
	for i := range c.Routers {
		if c.Routers[i].Tunnel != "" && !ids[c.Routers[i].Tunnel] {
			c.Routers[i].Tunnel = ""
		}
	}
	if err := c.validateProfiles(); err != nil {
		return err
	}
	c.ExitsKnown, c.OnlyHereKnown = false, false
	c.dropExits()
	c.makeExits()
	if err := c.checkExits(ids); err != nil {
		return err
	}
	c.mirrorExits()
	lists := map[string]bool{}
	for _, l := range c.RuleLists {
		if l.Name == "" {
			return errors.New("a rule list has no name")
		}
		if lists[l.Name] {
			return fmt.Errorf("rule list %q exists twice", l.Name)
		}
		lists[l.Name] = true
		if err := CheckList(l); err != nil && !(inRules(err) && had(hadList, hissText(l.Domains))) {
			return fmt.Errorf("rule list %q: %w", l.Name, err)
		}
	}
	checkSettings := func(where string, s Settings) error {
		if err := s.Leak.checkDNS(); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if v := s.Leak.IPv6; v != "" && v != LeakIPv6Tunnel && v != LeakIPv6Block {
			return fmt.Errorf("%s: ipv6 %q: want tunnel, block or nothing", where, v)
		}
		for _, t := range s.Tunnels {
			if !ids[t] {
				return fmt.Errorf("%s: unknown tunnel %q", where, t)
			}
		}
		return nil
	}
	if err := checkSettings("global settings", c.Global); err != nil {
		return err
	}
	if err := checkMissing("global settings", c.Global.Missing, false); err != nil {
		return err
	}
	folders := map[string]bool{}
	for _, f := range c.Folders {
		if strings.TrimSpace(f.Name) == "" {
			return errors.New("a folder has no name")
		}
		if folders[f.Name] {
			return fmt.Errorf("folder %q exists twice", f.Name)
		}
		folders[f.Name] = true
		if err := checkSettings(fmt.Sprintf("folder %q", f.Name), f.Settings); err != nil {
			return err
		}
		if err := checkMissing(fmt.Sprintf("folder %q", f.Name), f.Missing, false); err != nil {
			return err
		}
	}
	for i := range c.Folders {
		f := &c.Folders[i]
		// A folder whose parent was deleted moves to the top level.
		if f.Parent == f.Name || (f.Parent != "" && !folders[f.Parent]) {
			f.Parent = ""
		}
	}
	for _, f := range c.Folders {
		if chain := c.folderChain(f.Name); chain[len(chain)-1].Parent != "" {
			return fmt.Errorf("folder %q is inside itself (through %q)", f.Name, chain[len(chain)-1].Name)
		}
	}
	pids, uids := map[int]bool{}, map[string]bool{}
	for i, own := range c.Policies {
		where := fmt.Sprintf("policy %q", own.Name)
		switch own.Selection {
		case "", SelectLatency, SelectSpeed, SelectBalanced:
		case SelectPriority:
			c.Policies[i].Selection = ""
		default:
			return fmt.Errorf("%s: selection %q: want latency, speed or balanced, or nothing for the tunnels' order", where, own.Selection)
		}
		if own.Country != "" {
			own.Country = strings.ToUpper(strings.TrimSpace(own.Country))
			if !IsCountry(own.Country) {
				return fmt.Errorf("%s: country %q: want its code of two letters, such as JP", where, own.Country)
			}
			c.Policies[i].Country = own.Country
		}
		if own.ID < 0 {
			return fmt.Errorf("%s: id %d: it cannot be negative", where, own.ID) // Led
		}
		if pids[own.ID] {
			return fmt.Errorf("%s: id %d is used twice", where, own.ID)
		}
		pids[own.ID] = true
		// A copy made by an app that does not know uids is a new policy.
		if uids[own.UID] {
			c.Policies[i].UID = ""
		}
		uids[own.UID] = true
		if own.Folder != "" && !folders[own.Folder] {
			// A folder named only by its policies: an empty one.
			c.Folders = append(c.Folders, Folder{Name: own.Folder})
			folders[own.Folder] = true
		}
		if err := checkSettings(where, Settings{Tunnels: own.Tunnels, Leak: own.Leak}); err != nil {
			return err
		}
		if err := checkMissing(where, own.Missing, true); err != nil {
			return err
		}
		lines, err := tabLines(own.MITM)
		if own.twoTexts() && !(had(hadTab, hissText(own.MITM)) && had(hadRules, hissText(own.Domains))) {
			err = errTwoTexts
		}
		if inRules(err) && had(hadTab, hissText(own.MITM)) {
			lines, err = own.MITM, nil
		}
		if err != nil {
			return fmt.Errorf("%s: HTTPS interception: %w", where, err)
		}
		rules, err := contentRules(own.Content)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		c.Policies[i].MITM, c.Policies[i].Content = lines, rules
		if names, ok := UsedLists(own.Domains); ok {
			c.Policies[i].Lists, own.Lists = names, names
		}
		c.Policies[i].MITMHeld = own.MITMHeld && c.HasTab(c.Policies[i])
		c.Policies[i].MITMAgreed = c.Policies[i].agreed()
		c.Policies[i].tidyHere()
		if err := c.checkPlaces(where, own); err != nil {
			return err
		}
		p := c.Effective(own)
		switch p.Action {
		case "", ActionTunnel:
			if len(p.Tunnels) == 0 && len(p.Missing) == 0 && (c.Mode != ModeConnected || !c.usesRouter(&p)) {
				if gone := lostTunnel[own.ID]; len(gone) > 0 {
					return fmt.Errorf("the tunnel %q was deleted, but the policy %q still uses it: choose another tunnel for the policy", gone[0], own.Name)
				}
				return fmt.Errorf("%s: no tunnel chosen", where)
			}
		case ActionDirect, ActionBlock, ActionVia:
		default:
			return fmt.Errorf("%s: action %q: want tunnel, via, direct or block", where, p.Action)
		}
		for _, n := range p.Lists {
			if !lists[n] {
				return fmt.Errorf("%s: unknown rule list %q", where, n)
			}
		}
		tags := map[string]bool{}
		for _, a := range p.Apps {
			r, err := ParseApp(a)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if r.Tag != "" {
				tags[r.Tag] = true
			}
		}
		for _, a := range p.ExcludeApps {
			if err := CheckLeftOut(a); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
		if err := c.checkMITMVersion(p); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if IsHiss(p.Domains) {
			if err := c.checkHiss(p, had); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			continue
		}
		for _, n := range p.Lists {
			if l, _ := c.List(n); IsHiss(l.Domains) {
				return fmt.Errorf("%s: the rule list %q is in version 2 of the rules and the policy is in version 1: change the policy to version 2 first", where, n)
			}
		}
		if err := checkRules(p.Domains, p.CIDRs, tags); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	if err := c.CheckMITMLists(); err != nil {
		return err
	}
	if err := c.checkDevices(); err != nil {
		return err
	}
	c.QuotedSites = len(c.siteLines()) > 0
	c.NamedStars = c.hasStars()
	return nil
}

// checkPlaces checks a policy's per-place actions.
func (c *Config) checkPlaces(where string, p Policy) error {
	if p.DropMode != "" && p.DropMode != DropReject && p.DropMode != DropPretend {
		return fmt.Errorf("%s: drop_mode %q: want reject or pretend", where, p.DropMode)
	}
	if p.ViaFallback != "" && p.ViaFallback != FallbackTunnels && p.ViaFallback != FallbackBlock {
		return fmt.Errorf("%s: via_fallback %q: want tunnels or block", where, p.ViaFallback)
	}
	check := func(at string, pl Place, router bool) error {
		switch pl.Action {
		case "", ActionTunnel, ActionDirect, ActionBlock:
		case ActionVia:
			_, saved := c.SavedRouter(pl.Via)
			if _, lacks := p.MissingRouterName(pl.Via); !saved && !lacks {
				return fmt.Errorf("%s %s: hands connections to a router that is not saved", where, at)
			}
		case PlaceRouterPolicy:
			if !router {
				return fmt.Errorf("%s %s: a router's policy is only there at a router", where, at)
			}
			if pl.RouterPolicy == "" {
				return fmt.Errorf("%s %s: no router policy named", where, at)
			}
		case PlaceRouterDecides:
			if !router {
				return fmt.Errorf("%s %s: \"the router decides\" is only there at a router", where, at)
			}
		default:
			return fmt.Errorf("%s %s: action %q", where, at, pl.Action)
		}
		return nil
	}
	if err := check("away", Place{Action: p.Action, Via: p.Via}, false); err != nil {
		return err
	}
	for key, pl := range p.AtRouters {
		r, ok := c.SavedRouter(key)
		if !ok {
			return fmt.Errorf("%s: a choice for a router that is not saved", where)
		}
		if err := check("at "+r.Name, pl, true); err != nil {
			return err
		}
	}
	return check("at other routers", p.OtherRouters, true)
}

// CheckList reports what keeps the rules of a list from being saved.
func CheckList(l RuleList) error {
	if !IsHiss(l.Domains) {
		return checkRules(l.Domains, l.CIDRs, nil)
	}
	if len(l.ASNs)+len(l.CIDRs) > 0 {
		return errInHiss
	}
	text := strings.Join(l.Domains, "\n")
	if err := checkHissText(text); err != nil {
		return err
	}
	if names, _ := UsedLists(l.Domains); len(names) > 0 {
		return errors.New("a rule list cannot use another one: choose both in the policy")
	}
	return noTurns(text, "a rule list cannot turn policies on or off: put this rule into a policy")
}

// checkRules checks rule lines. tags are the policy's app tags; nil for a
// rule list, which policies with different tags may use.
func checkRules(domains, cidrs []string, tags map[string]bool) error {
	domains, scoped, err := SplitAppSites(domains)
	if err != nil {
		return err
	}
	for _, s := range scoped {
		if tags != nil && s.Tag != "" && !tags[s.Tag] {
			return fmt.Errorf("rule %q: %w", s.Raw, UnknownTag(s.Tag))
		}
	}
	domains, _, err = SplitExcluded(domains)
	if err != nil {
		return err
	}
	if _, errs := match.Compile(domains); len(errs) > 0 {
		return fmt.Errorf("rule %q: %s", errs[0].Rule, errs[0].Error)
	}
	for _, c := range cidrs {
		if _, err := ParsePrefix(c); err != nil {
			return err
		}
	}
	return nil
}

// ExcludedAddress reads an exclusion of an address or a range, as
// ruleset.ExcludedAddress.
func ExcludedAddress(line string) (p netip.Prefix, ok bool, err error) {
	return ruleset.ExcludedAddress(line)
}

// SplitExcluded takes the exclusions of addresses out of domain rules.
// The error is about the first bad one, which is left out.
func SplitExcluded(domains []string) (rest []string, nets []netip.Prefix, err error) {
	return ruleset.SplitExcluded(domains)
}

// ParsePrefix reads an address range or a single address.
func ParsePrefix(s string) (netip.Prefix, error) { return ruleset.ParsePrefix(s) }
