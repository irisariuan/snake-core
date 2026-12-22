package server

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/irisariuan/snake-core/platform"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/config"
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
		cert, key, _, err := auth.GenerateIdentity("snake-server")
		if err != nil {
			return false, err
		}
		c.Cert, c.Key = string(cert), string(key)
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
		k, err := auth.NewKnockKey()
		if err != nil {
			return false, err
		}
		c.KnockKey = k.String()
		changed = true
	}
	if c.MambaKey == "" {
		priv, _, err := mamba.GenerateKey()
		if err != nil {
			return false, err
		}
		c.MambaKey = priv.String()
		changed = true
	}
	if c.WS && c.WSPath == "" {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return false, err
		}
		c.WSPath = "/" + base64.RawURLEncoding.EncodeToString(b)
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
	if _, err := build(c); err != nil {
		return err
	}
	gw, _ := gateway(c)
	return overlapsLocal(gw)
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

// nextAddress is the lowest free device address in gw's network.
func nextAddress(gw netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	taken := map[netip.Addr]bool{gw.Addr(): true}
	for _, a := range used {
		taken[a] = true
	}
	network := gw.Masked()
	last := lastAddr(network)
	for a := network.Addr().Next(); a.IsValid() && network.Contains(a) && a != last; a = a.Next() {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("the tunnel network %s has no free address", network)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// built is a checked configuration in the form the server runs it.
type built struct {
	id     tls.Certificate
	knock  auth.KnockKey
	mkey   mamba.Key
	mtu    int
	cc     transport.Congestion
	gw     netip.Prefix
	routes []netip.Prefix
	devs   []auth.Device
	// params by pin, Mamba devices by key, device names by address.
	params map[string]tunnel.Params
	mdevs  map[mamba.Key]auth.Device
	byAddr map[netip.Addr]string
	// mambaOf is each device's Mamba key, to tell whose changed.
	mambaOf map[string]string
}

func build(c *config.Server) (*built, error) {
	b := &built{params: map[string]tunnel.Params{}, mdevs: map[mamba.Key]auth.Device{}, byAddr: map[netip.Addr]string{}, mambaOf: map[string]string{}}
	var err error
	if b.id, err = tls.X509KeyPair([]byte(c.Cert), []byte(c.Key)); err != nil {
		return nil, fmt.Errorf("the server's key: %w", err)
	}
	if b.knock, err = auth.ParseKnockKey(c.KnockKey); err != nil {
		return nil, errors.New("no valid knock key")
	}
	if b.mkey, err = mamba.ParseKey(c.MambaKey); err != nil {
		return nil, errors.New("no valid Mamba key for the server")
	}
	switch {
	case c.MTU == 0:
		b.mtu = tunnel.DefaultMTU
	case c.MTU < 576 || c.MTU > 1372:
		return nil, fmt.Errorf("mtu %d is outside 576..1372", c.MTU)
	default:
		b.mtu = c.MTU
	}
	if b.cc, err = transport.ParseCongestion(c.Congestion); err != nil {
		return nil, err
	}
	if c.NoViper && !c.WS && !c.UsesMambaKey() {
		return nil, errors.New("turn on at least one protocol: Viper, Boa, Mamba, Krait or Cobra")
	}
	if c.Krait {
		if strings.TrimSpace(c.KraitMeet) == "" {
			return nil, errors.New("Krait needs a meeting point: enter its address (https://…)")
		}
		if err := krait.CheckMeet(c.KraitMeet); err != nil {
			return nil, fmt.Errorf("Krait: %w", err)
		}
		for _, s := range c.KraitSTUN {
			if err := krait.CheckSTUN(s); err != nil {
				return nil, fmt.Errorf("Krait: %w", err)
			}
		}
	}
	for _, p := range []struct {
		on   bool
		port int
		name string
	}{{!c.NoViper || c.WS, c.Port, "Viper/Boa"}, {c.MambaPort != 0, c.MambaPort, "Mamba"}, {c.CobraPort != 0, c.CobraPort, "Cobra"}} {
		if p.on && (p.port < 1 || p.port > 65535) {
			return nil, fmt.Errorf("%s port %d is outside 1..65535", p.name, p.port)
		}
	}
	if !c.NoViper && c.MambaPort == c.Port {
		return nil, fmt.Errorf("Viper already uses UDP port %d: give Mamba another port", c.Port)
	}
	if c.WS && c.CobraPort == c.Port {
		return nil, fmt.Errorf("Boa already uses TCP port %d: give Cobra another port", c.Port)
	}
	if c.WS && (len(c.WSPath) < 2 || c.WSPath[0] != '/') {
		return nil, errors.New("Boa has no path")
	}
	if b.gw, err = gateway(c); err != nil {
		return nil, err
	}
	network := b.gw.Masked()
	for _, r := range c.Routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("route %q is not a network like 192.168.1.0/24", r)
		}
		b.routes = append(b.routes, p.Masked())
	}
	if len(b.routes) == 0 {
		b.routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	}
	used := map[netip.Addr]string{b.gw.Addr(): "this computer"}
	for _, d := range c.Devices {
		if !auth.ValidPin(d.Pin) {
			return nil, fmt.Errorf("device %q: the pin is not valid (copy it as the device shows it)", d.Name)
		}
		if _, dup := b.params[d.Pin]; dup {
			return nil, fmt.Errorf("device %q repeats the pin of another device", d.Name)
		}
		a, err := netip.ParseAddr(d.Address)
		if err != nil {
			return nil, fmt.Errorf("device %q has no tunnel address", d.Name)
		}
		if who, dup := used[a]; dup {
			return nil, fmt.Errorf("device %q: address %s is already used by %s", d.Name, a, who)
		}
		if !network.Contains(a) || a == network.Addr() || a == lastAddr(network) {
			return nil, fmt.Errorf("device %q: address %s is outside the tunnel network %s", d.Name, a, network)
		}
		used[a] = "device " + d.Name
		dev := auth.Device{Name: d.Name, Pin: d.Pin}
		b.devs = append(b.devs, dev)
		if d.MambaKey != "" {
			k, err := mamba.ParseKey(d.MambaKey)
			if err != nil {
				return nil, fmt.Errorf("device %q: the Mamba key is not valid (copy it as the device shows it)", d.Name)
			}
			if other, dup := b.mdevs[k]; dup {
				return nil, fmt.Errorf("devices %q and %q have the same Mamba key", other.Name, d.Name)
			}
			b.mdevs[k] = dev
		}
		b.params[d.Pin] = tunnel.Params{
			Addresses: []netip.Prefix{netip.PrefixFrom(a, 32)},
			Routes:    b.routes,
			// The server answers lookups at its own address, through
			// this device's policies.
			DNS: []netip.Addr{b.gw.Addr()},
		}
		b.byAddr[a] = d.Name
		b.mambaOf[d.Name] = d.MambaKey
	}
	return b, nil
}

// Invite is the line devices are set up with: host is the name or
// address they dial. With Krait there need not be one: the invite then
// offers only Krait, and says if there is more ("partial"), so that a
// device paired nearby keeps the addresses it has for the rest.
func Invite(c *config.Server, host string) (string, error) {
	if c == nil || !c.On {
		return "", errors.New("the server is off")
	}
	b, err := build(c)
	if err != nil {
		return "", err
	}
	host = strings.TrimSpace(host)
	if host == "" && !c.Krait {
		return "", errors.New("no host: enter the name or address devices reach this computer at")
	}
	pin, err := auth.IdentityPin(b.id)
	if err != nil {
		return "", err
	}
	pub, err := mamba.PublicKey(b.mkey)
	if err != nil {
		return "", err
	}
	inv := invite{Version: 1, ServerPin: pin}
	inv.Endpoints.Order = []string{}
	if host == "" && (c.MambaPort != 0 || c.CobraPort != 0 || !c.NoViper || c.WS) {
		inv.Endpoints.Partial = true
		if !c.NoViper {
			inv.KnockKey = c.KnockKey
		}
	}
	if c.MambaPort != 0 && host != "" {
		inv.MambaKey = pub.String()
		inv.Endpoints.MambaAddr = net.JoinHostPort(host, strconv.Itoa(c.MambaPort))
		inv.Endpoints.Order = append(inv.Endpoints.Order, "mamba")
	}
	if c.Krait {
		inv.MambaKey = pub.String()
		inv.Endpoints.KraitMeet = c.KraitMeet
		inv.Endpoints.KraitRoom = krait.Room(b.mkey)
		inv.Endpoints.KraitSTUN = c.KraitSTUN
		inv.Endpoints.Order = append(inv.Endpoints.Order, "krait")
	}
	if c.CobraPort != 0 && host != "" {
		inv.MambaKey = pub.String()
		inv.Endpoints.CobraAddr = net.JoinHostPort(host, strconv.Itoa(c.CobraPort))
		inv.Endpoints.Order = append(inv.Endpoints.Order, "cobra")
	}
	hp := net.JoinHostPort(host, strconv.Itoa(c.Port))
	if !c.NoViper && host != "" {
		inv.KnockKey = c.KnockKey
		inv.Endpoints.QUICAddr = hp
		inv.Endpoints.Order = append(inv.Endpoints.Order, "quic")
	}
	if c.WS && host != "" {
		inv.Endpoints.WSURL = "wss://" + hp + c.WSPath
		inv.Endpoints.PinOuter = true
		inv.Endpoints.Order = append(inv.Endpoints.Order, "ws")
	}
	raw, _ := json.Marshal(inv)
	return invitePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// invitePrefix and invite are the invite format of the snakey program
// and the router (snakey-protocol cmd/snakey/setup.go, snake
// internal/snakey/conf.go); package snakey of this module reads it.
const invitePrefix = "snakey-invite:"

type invite struct {
	Version   int    `json:"v"`
	ServerPin string `json:"server_pin"`
	KnockKey  string `json:"knock_key,omitempty"`
	MambaKey  string `json:"mamba_key,omitempty"`
	Endpoints struct {
		QUICAddr  string   `json:"quic_addr,omitempty"`
		MambaAddr string   `json:"mamba_addr,omitempty"`
		CobraAddr string   `json:"cobra_addr,omitempty"`
		KraitMeet string   `json:"krait_meet,omitempty"`
		KraitRoom string   `json:"krait_room,omitempty"`
		KraitSTUN []string `json:"krait_stun,omitempty"`
		WSURL     string   `json:"ws_url,omitempty"`
		PinOuter  bool     `json:"pin_outer,omitempty"`
		Partial   bool     `json:"partial,omitempty"`
		Order     []string `json:"order"`
	} `json:"endpoints"`
}
