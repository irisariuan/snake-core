// Package config is the Snake client's configuration: the device's own
// tunnels (isolated mode), its policies and the router it is paired with
// (connected mode).
//
// Policies use the router's rule language (package match of snake) and
// add one match the router does not have: the app that opened the
// connection.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/irisariuan/snake/pkg/match"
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
	// Action is tunnel (default), direct or block.
	Action string `json:"action,omitempty"`
	// Tunnels are the device's own tunnels, in priority order.
	Tunnels []string `json:"tunnels,omitempty"`
	// RouterPolicy names the policy of the home router that carries this
	// policy's connections while the device is at home in connected
	// mode (the router must offer it to client apps). Empty: at home
	// the connections go out as the router routes them by itself.
	RouterPolicy string `json:"router_policy,omitempty"`
	KillSwitch   bool   `json:"kill_switch,omitempty"` // block instead of direct when no tunnel is usable
	// Apps and ExcludeApps are app rules, see ParseApp.
	Apps        []string `json:"apps,omitempty"`
	ExcludeApps []string `json:"exclude_apps,omitempty"`
	Domains     []string `json:"domains,omitempty"` // rule lines, the router's format
	ASNs        []int    `json:"asns,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
	Lists       []string `json:"lists,omitempty"` // names of rule lists merged in
}

// RuleList is a named, reusable set of rules, as on the router.
type RuleList struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Source      string   `json:"source,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	ASNs        []int    `json:"asns,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
}

// Router is the home router of connected mode. The device is at home
// when the network's router proves it holds this key. Nothing secret is
// kept: the router gives the app no token and no tunnel settings.
type Router struct {
	Key  string `json:"key"`            // the router's public key, base64
	Name string `json:"name,omitempty"` // shown in the app
	Port int    `json:"port,omitempty"` // of the router's snake API; 0: 8444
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
	Router    *Router    `json:"router,omitempty"`
}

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
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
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

// Rules returns a policy's own rules merged with its lists'.
func (c *Config) Rules(p Policy) (domains []string, asns []int, cidrs []string) {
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
func (c *Config) Validate() error {
	switch c.Mode {
	case "":
		c.Mode = ModeIsolated
	case ModeIsolated, ModeConnected:
	default:
		return fmt.Errorf("mode %q: want isolated or connected", c.Mode)
	}
	ids := map[string]bool{}
	for _, t := range c.Tunnels {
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
	lists := map[string]bool{}
	for _, l := range c.RuleLists {
		if l.Name == "" {
			return errors.New("a rule list has no name")
		}
		if lists[l.Name] {
			return fmt.Errorf("rule list %q exists twice", l.Name)
		}
		lists[l.Name] = true
		if err := checkRules(l.Domains, l.CIDRs); err != nil {
			return fmt.Errorf("rule list %q: %w", l.Name, err)
		}
	}
	pids := map[int]bool{}
	for _, p := range c.Policies {
		where := fmt.Sprintf("policy %q", p.Name)
		if pids[p.ID] {
			return fmt.Errorf("%s: id %d is used twice", where, p.ID)
		}
		pids[p.ID] = true
		switch p.Action {
		case "", ActionTunnel:
			if len(p.Tunnels) == 0 && (c.Mode != ModeConnected || p.RouterPolicy == "") {
				return fmt.Errorf("%s: no tunnel chosen", where)
			}
			for _, t := range p.Tunnels {
				if !ids[t] {
					return fmt.Errorf("%s: unknown tunnel %q", where, t)
				}
			}
		case ActionDirect, ActionBlock:
		default:
			return fmt.Errorf("%s: action %q: want tunnel, direct or block", where, p.Action)
		}
		for _, n := range p.Lists {
			if !lists[n] {
				return fmt.Errorf("%s: unknown rule list %q", where, n)
			}
		}
		for _, a := range append(append([]string{}, p.Apps...), p.ExcludeApps...) {
			if _, err := ParseApp(a); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
		if err := checkRules(p.Domains, p.CIDRs); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	return nil
}

func checkRules(domains, cidrs []string) error {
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

// ParsePrefix reads an address range or a single address.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or address range", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
