package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// Network is what the settings of a router have and those of a phone or
// computer do not: a router decides for the devices of a whole network. With
// it, the policies' app rules name devices: device: with the hardware address,
// address or range of one, and group: with the name of one of Groups.
type Network struct {
	// Devices are names for devices.
	Devices []NetworkDevice `json:"devices,omitempty"`
	Groups  []DeviceGroup   `json:"groups,omitempty"`
	// Tunnels are the names of tunnels that the router's own system runs.
	// Policies use them like Config.Tunnels, and nothing more is known of
	// them here.
	Tunnels []string `json:"tunnels,omitempty"`
	// Platform are settings that only this kind of router knows. This package
	// keeps them as they are. A policy's are in Policy.Platform.
	Platform json.RawMessage `json:"platform,omitempty"`
}

// NetworkDevice is a device's name. ID is its hardware address, or for one
// that has none on the network (a device of a VPN server) its address or range.
type NetworkDevice struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// DeviceGroup is a named set of devices, by their ids.
type DeviceGroup struct {
	Name    string   `json:"name"`
	Devices []string `json:"devices"`
}

// ErrNetwork: a router's settings are not for a phone or computer. Rules for
// devices of its network would match nothing here, and what they send into a
// tunnel would go out without one.
var ErrNetwork = errors.New("these are the settings of a router; they cannot be used on this device")

// How a policy of a router can choose among its tunnels, besides
// SelectLatency.
const (
	SelectSpeed    = "speed"
	SelectBalanced = "balanced"
)

// ValidateNetwork is Validate for the settings of a router.
func (c *Config) ValidateNetwork() error {
	if c.Network == nil {
		return errors.New("the settings of a router have no network")
	}
	if err := c.Network.validate(); err != nil {
		return err
	}
	return c.validate()
}

// refuseNetwork is an error for settings that only a router can use.
func (c *Config) refuseNetwork() error {
	if c.Network != nil || slices.ContainsFunc(c.Policies, func(p Policy) bool { return p.Platform != nil }) {
		return ErrNetwork
	}
	return nil
}

func (n *Network) validate() error {
	for _, d := range n.Devices {
		if err := checkDevice(d.ID); err != nil {
			return fmt.Errorf("device %q: %w", d.Name, err)
		}
	}
	seen := map[string]bool{}
	for _, g := range n.Groups {
		if strings.TrimSpace(g.Name) == "" {
			return errors.New("a group of devices has no name")
		}
		if seen[g.Name] {
			return fmt.Errorf("the group of devices %q exists twice", g.Name)
		}
		seen[g.Name] = true
		for _, d := range g.Devices {
			if err := checkDevice(d); err != nil {
				return fmt.Errorf("group %q: %w", g.Name, err)
			}
		}
	}
	return nil
}

// checkDevice checks the id of a device of the network.
func checkDevice(id string) error {
	if hw, err := net.ParseMAC(id); err == nil && len(hw) == 6 {
		return nil
	}
	if a, err := netip.ParseAddr(id); err == nil && a.Zone() == "" {
		return nil
	}
	if _, err := netip.ParsePrefix(id); err == nil {
		return nil
	}
	return fmt.Errorf("%q is no hardware address, address or range", id)
}

// checkGroups checks that the groups which a policy's app rules name are
// there. Elsewhere than on a router (n is nil) such a rule matches nothing.
func (n *Network) checkGroups(p Policy) error {
	if n == nil {
		return nil
	}
	var rules []AppRule
	for _, a := range slices.Concat(p.Apps, p.ExcludeApps) {
		if r, err := ParseApp(a); err == nil {
			rules = append(rules, r)
		}
	}
	_, scoped, _ := SplitAppSites(p.Domains)
	for _, s := range scoped {
		rules = append(rules, s.App)
	}
	for _, r := range rules {
		if r.Kind == AppGroup && !slices.ContainsFunc(n.Groups, func(g DeviceGroup) bool { return g.Name == r.Val }) {
			return fmt.Errorf("app rule %q: there is no such group of devices", r.Raw)
		}
	}
	return nil
}
