package server

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/snakeyserve"
)

// Fill completes a server that is switched on: it makes the keys it
// lacks, sets the default ports when the server is new, makes Boa's path
// and gives each device without an address the next free one. It
// reports whether anything changed (the configuration must be saved
// then). A server that is off is left as it is.
func Fill(c *config.Server) (bool, error) {
	if c == nil || !c.On {
		return false, nil
	}
	changed := false
	if c.Cert == "" || c.Key == "" {
		cert, key, _, err := snakeyserve.NewIdentity("snake-server")
		if err != nil {
			return false, err
		}
		c.Cert, c.Key = cert, key
		// A new server: the ports a router's server uses too.
		if c.Port == 0 && c.MambaPort == 0 && c.CobraPort == 0 && !c.Krait && !c.NoViper {
			c.Port, c.MambaPort = config.DefaultServerPort, config.DefaultServerMambaPort
		}
		changed = true
	}
	if c.Port == 0 && (!c.NoViper || c.WS) {
		c.Port = config.DefaultServerPort
		changed = true
	}
	if c.KnockKey == "" {
		k, err := snakeyserve.NewKnockKey()
		if err != nil {
			return false, err
		}
		c.KnockKey = k
		changed = true
	}
	if c.MambaKey == "" {
		k, err := snakeyserve.NewMambaKey()
		if err != nil {
			return false, err
		}
		c.MambaKey = k
		changed = true
	}
	if c.WS && c.WSPath == "" {
		p, err := snakeyserve.NewWSPath()
		if err != nil {
			return false, err
		}
		c.WSPath = p
		changed = true
	}
	gw, err := gateway(c)
	if err != nil {
		return false, err
	}
	// A device whose address is outside the tunnel network (the network
	// was changed) gets a new one.
	network := gw.Masked()
	var used []netip.Addr
	for i, d := range c.Devices {
		a, err := netip.ParseAddr(d.Address)
		if err == nil && network.Contains(a) && a != network.Addr() && a != lastAddr(network) &&
			a != gw.Addr() && !slices.Contains(used, a) {
			used = append(used, a)
		} else if d.Address != "" {
			c.Devices[i].Address = ""
			changed = true
		}
	}
	for i, d := range c.Devices {
		if d.Address != "" {
			continue
		}
		a, err := nextAddress(gw, used)
		if err != nil {
			return false, err
		}
		c.Devices[i].Address = a.String()
		used = append(used, a)
		changed = true
	}
	return changed, nil
}

// Check validates a server configuration without starting it.
func Check(c *config.Server) error {
	if c == nil || !c.On {
		return nil
	}
	conf, err := confOf(c)
	if err != nil {
		return err
	}
	if err := conf.Check(); err != nil {
		return err
	}
	return overlapsLocal(conf.Address)
}

// overlapsLocal refuses a tunnel network this computer is on: the
// engine tells devices apart by their address, so this computer's own
// connections from such an address would count as a device's.
func overlapsLocal(gw netip.Prefix) error {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Masked().Overlaps(gw.Masked()) {
			return fmt.Errorf("the tunnel network %s overlaps this computer's network %s: pick another", gw.Masked(), p.Masked())
		}
	}
	return nil
}

func gateway(c *config.Server) (netip.Prefix, error) {
	s := c.Address
	if s == "" {
		s = config.DefaultServerAddress
	}
	gw, err := netip.ParsePrefix(s)
	if err != nil || !gw.Addr().Is4() || gw.Bits() < 16 || gw.Bits() > 30 || gw.Addr() == gw.Masked().Addr() {
		return netip.Prefix{}, fmt.Errorf("the tunnel network must be an IPv4 address with a prefix length of 16 to 30, like %s", config.DefaultServerAddress)
	}
	if gw.Masked().Overlaps(platform.Addr4.Masked()) {
		return netip.Prefix{}, fmt.Errorf("the tunnel network %s overlaps the helper's own %s", gw.Masked(), platform.Addr4.Masked())
	}
	return gw, nil
}

func nextAddress(gw netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	return snakeyserve.NextAddress(gw, used)
}

func lastAddr(p netip.Prefix) netip.Addr { return snakeyserve.LastAddr(p) }

// confOf is what the server runs with.
func confOf(c *config.Server) (*snakeyserve.Conf, error) {
	gw, err := gateway(c)
	if err != nil {
		return nil, err
	}
	o := &snakeyserve.Conf{Self: "this computer", Cert: c.Cert, Key: c.Key, KnockKey: c.KnockKey,
		Port: c.Port, NoViper: c.NoViper, WS: c.WS, WSPath: c.WSPath,
		MambaPort: c.MambaPort, MambaKey: c.MambaKey, CobraPort: c.CobraPort,
		Krait: c.Krait, KraitMeet: c.KraitMeet, KraitSTUN: slices.Clone(c.KraitSTUN),
		Passthrough: c.Passthrough, MTU: c.MTU, Congestion: c.Congestion, Address: gw,
		// The server answers lookups at its own address, through this
		// device's policies.
		DNS: []netip.Addr{gw.Addr()}}
	for _, r := range c.Routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("route %q is not a network like 192.168.1.0/24", r)
		}
		o.Routes = append(o.Routes, p.Masked())
	}
	if len(o.Routes) == 0 {
		o.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	for _, d := range c.Devices {
		a, err := netip.ParseAddr(d.Address)
		if err != nil {
			return nil, fmt.Errorf("device %q has no tunnel address", d.Name)
		}
		if a == lastAddr(gw.Masked()) {
			return nil, fmt.Errorf("device %q: address %s is outside the tunnel network %s", d.Name, a, gw.Masked())
		}
		o.Devices = append(o.Devices, snakeyserve.Device{Name: d.Name, Pin: d.Pin, Address: a, MambaKey: d.MambaKey})
	}
	return o, nil
}

// Invite is the line devices are set up with: host is the name or address
// they dial (snakeyserve.Conf.Invite).
func Invite(c *config.Server, host string) (string, error) {
	if c == nil || !c.On {
		return "", errors.New("the server is off")
	}
	conf, err := confOf(c)
	if err == nil {
		err = conf.Check()
	}
	if err != nil {
		return "", err
	}
	inv, err := conf.Invite(strings.TrimSpace(host))
	if errors.Is(err, snakeyserve.ErrNoHost) {
		err = errors.New("no host: enter the name or address devices reach this computer at")
	}
	return inv, err
}
