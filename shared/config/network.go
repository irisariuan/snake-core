package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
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

// ValidateNetwork is Validate for the settings of a router.
func (c *Config) ValidateNetwork() error {
	if c.Network == nil {
		return errors.New("the settings of a router have no network")
	}
	if err := c.Network.validate(); err != nil {
		return err
	}
	return c.validate(allNew)
}

// refuseNetwork is an error for settings that only a router can use.
func (c *Config) refuseNetwork() error {
	router := func(p Policy) bool { return len(p.Platform) > 0 && string(p.Platform) != "null" }
	if c.Network != nil || slices.ContainsFunc(c.Policies, router) {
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
	_, _, err := readDevice(id)
	return err
}

// readDevice reads the id of a device of the network: its hardware address, or
// its address or range.
func readDevice(id string) (hw string, in netip.Prefix, err error) {
	if m, err := net.ParseMAC(id); err == nil && len(m) == 6 {
		return m.String(), in, nil
	}
	if a, err := netip.ParseAddr(id); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return "", netip.PrefixFrom(a, a.BitLen()), nil
	}
	if p, err := netip.ParsePrefix(id); err == nil && !p.Addr().Is4In6() {
		return "", p, nil
	}
	return "", in, fmt.Errorf("%q is no hardware address, address or range", id)
}

// Devices tells the app rules which device of a router's network a connection
// is from. It is immutable: make a new one when the settings change.
type Devices struct {
	hw   map[string][]string // the groups of a hardware address
	nets []groupNet
}

type groupNet struct {
	in    netip.Prefix
	group string
}

// NewDevices reads the groups of a network (nil: there are none).
func NewDevices(n *Network) *Devices {
	d := &Devices{hw: map[string][]string{}}
	if n == nil {
		return d
	}
	for _, g := range n.Groups {
		for _, id := range g.Devices {
			switch hw, in, err := readDevice(id); {
			case err != nil: // refused by ValidateNetwork
			case hw != "":
				d.hw[hw] = append(d.hw[hw], g.Name)
			default:
				d.nets = append(d.nets, groupNet{in, g.Name})
			}
		}
	}
	return d
}

// App is the device with this address and hardware address ("" when it is
// unknown or there is none, as for a device of a VPN server). A device is the
// same over IPv4 and IPv6 only when its hardware address is known. While it is
// not, the rules that name it by that do not match, and
// what rules remember for it (sessions go by App.Device) is not found: find the
// hardware address the same way for a device's lookups and its connections.
func (d *Devices) App(addr netip.Addr, hw string) App {
	a := App{Addr: addr.Unmap().WithZone("")}
	if m, err := net.ParseMAC(hw); err == nil && len(m) == 6 && m.String() != "00:00:00:00:00:00" {
		a.HW = m.String()
	}
	if a.Device = a.HW; a.Device == "" && a.Addr.IsValid() {
		a.Device = a.Addr.String()
	}
	a.Groups = slices.Clip(d.hw[a.HW])
	for _, n := range d.nets {
		if n.in.Contains(a.Addr) {
			a.Groups = append(a.Groups, n.group)
		}
	}
	return a
}

// checkDevices checks the app rules of a router's settings: each names a device
// or a group that is there. Any other would match nothing, and what the policy
// is for would go out without it.
func (c *Config) checkDevices() error {
	n := c.Network
	if n == nil {
		return nil
	}
	check := func(where string, rules []AppRule, err error) error {
		for _, r := range rules {
			if err != nil {
				break
			}
			switch {
			case r.Kind == AppGroup:
				if !slices.ContainsFunc(n.Groups, func(g DeviceGroup) bool { return g.Name == r.Val }) {
					err = fmt.Errorf("app rule %q: there is no such group of devices", r.Raw)
				}
			case r.Kind != AppDevice:
				err = fmt.Errorf("app rule %q: on a router, only device: and group: match", r.Raw)
			case r.Glob:
				err = fmt.Errorf("app rule %q: on a router, write one device's address", r.Raw)
			default:
				err = checkDevice(r.Val)
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		return nil
	}
	inSites := func(lines []string) (rules []AppRule, err error) {
		if IsHiss(lines) {
			d, _ := ruleset.CompileHiss(strings.Join(lines, "\n"), nil)
			for _, all := range HissApps(d.Set()) {
				rules = append(rules, all...)
			}
			return rules, nil
		}
		_, scoped, err := SplitAppSites(lines)
		for _, s := range scoped {
			if s.Tag == "" { // else it is one of the policy's
				rules = append(rules, s.App)
			}
		}
		return rules, err
	}
	for _, l := range c.RuleLists {
		rules, err := inSites(l.Domains)
		if err := check(fmt.Sprintf("rule list %q", l.Name), rules, err); err != nil {
			return err
		}
	}
	for _, p := range c.Policies {
		rules, err := ContentRule{Apps: slices.Concat(p.Apps, p.ExcludeApps)}.AppRules()
		sites, serr := inSites(p.Domains)
		if err := check(fmt.Sprintf("policy %q", p.Name), append(rules, sites...), errors.Join(err, serr)); err != nil {
			return err
		}
	}
	var content []ContentRule
	for _, p := range c.Policies {
		content = append(content, p.Content...)
	}
	for _, r := range content {
		rules, err := r.AppRules()
		if err := check("HTTPS interception", rules, err); err != nil {
			return err
		}
	}
	for _, p := range c.Policies {
		if !IsHiss(p.MITM) {
			continue
		}
		d, _ := interception.Compile(strings.Join(p.MITM, "\n"), nil)
		for _, all := range HissApps(d.Set()) {
			if err := check("HTTPS interception", all, nil); err != nil {
				return err
			}
		}
	}
	lines := c.siteLines()
	for i := range c.MITMLists {
		for j := range c.MITMLists[i].Lines {
			lines = append(lines, &c.MITMLists[i].Lines[j])
		}
	}
	for _, line := range lines {
		l, err := sitelist.Read(*line)
		if err != nil || l.Action == nil {
			continue // checked before
		}
		rules, err := ContentRule{Apps: l.Action.Apps}.AppRules()
		if err := check("HTTPS interception", rules, err); err != nil {
			return err
		}
	}
	return nil
}
