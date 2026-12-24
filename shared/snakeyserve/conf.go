// Package snakeyserve is a snakey server: other devices connect to it with
// Mamba, Krait, Cobra, Viper or Boa. The router (snake, internal/snakey) and
// the client core (its package server) both run it. What they give it is
// where the devices' packets go (Options.Open): on the router an interface of
// the kernel, on a computer a capture stack of the core.
package snakeyserve

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
)

// Device is a device allowed to connect.
type Device struct {
	Name    string
	Pin     string
	Address netip.Addr // its tunnel address
	// MambaKey is the device's Mamba public key; empty keeps the device
	// off Mamba, Krait and Cobra.
	MambaKey string
	// MayIssue lets the device hand out passes: short-lived access to
	// this server for another device (Options.Passes).
	MayIssue bool
}

// Conf is everything a server runs with.
type Conf struct {
	// Self is what error texts call the device the server runs on: "the
	// router".
	Self string `json:"-"`
	// Iface names the interface, for an Options.Open that makes one.
	Iface string
	// Cert and Key are the server's key pair (PEM); KnockKey is Viper's
	// knock secret.
	Cert, Key string
	KnockKey  string
	// Port is the UDP port of Viper (the HTTP/3 path) and, with WS, the
	// TCP port of Boa (the WebSocket, served over TLS with the server's
	// key). NoViper leaves Viper off.
	Port    int
	NoViper bool
	WS      bool
	WSPath  string
	// MambaPort is Mamba's UDP port; 0 leaves Mamba off. MambaKey is the
	// server's private key of Mamba, Krait and Cobra.
	MambaPort int
	MambaKey  string
	// MambaNoOffload turns off UDP offload (GSO and GRO) on Mamba.
	MambaNoOffload bool
	// CobraPort is Cobra's TCP port; 0 leaves Cobra off.
	CobraPort int
	// Krait lets devices connect with no port open: both sides find each
	// other through the meeting point at KraitMeet (https://…), which
	// carries no traffic. KraitSTUN are the servers that tell a side its
	// public address (none: the protocol's own).
	Krait     bool
	KraitMeet string
	KraitSTUN []string
	// Passthrough makes Mamba, Krait and Cobra encrypt only the headers of
	// packets whose payload is already encrypted (TLS, QUIC).
	Passthrough bool
	// Address is the server's own tunnel address with the tunnel
	// network's prefix length, e.g. 10.99.0.1/24.
	Address netip.Prefix
	// Routes are the networks devices reach through the tunnel (none: the
	// tunnel network), DNS the resolvers they are told to use.
	Routes []netip.Prefix
	DNS    []netip.Addr
	MTU    int
	// Congestion is Viper's congestion control for what the server sends:
	// "" or "none", or "bbr".
	Congestion string
	Devices    []Device
}

var (
	// ErrNoProtocol: all are off.
	ErrNoProtocol = errors.New("turn on at least one protocol: Viper, Boa, Mamba, Krait or Cobra")
	// ErrNoHost: only Krait needs none.
	ErrNoHost = errors.New("an invite needs the name or address devices reach the server at")
)

// NewIdentity makes a key pair (PEM) and returns its pin.
func NewIdentity(name string) (cert, key, pin string, err error) {
	c, k, pin, err := auth.GenerateIdentity(name)
	return string(c), string(k), pin, err
}

// NewKnockKey makes a knock key for Viper.
func NewKnockKey() (string, error) {
	k, err := auth.NewKnockKey()
	if err != nil {
		return "", err
	}
	return k.String(), nil
}

// NewMambaKey makes a Mamba private key.
func NewMambaKey() (string, error) {
	priv, _, err := mamba.GenerateKey()
	if err != nil {
		return "", err
	}
	return priv.String(), nil
}

// NewWSPath makes a long random path for Boa.
func NewWSPath() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "/" + base64.RawURLEncoding.EncodeToString(b), nil
}

// PinOf returns the pin of a PEM key pair.
func PinOf(cert, key string) (string, error) {
	id, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return "", err
	}
	return auth.IdentityPin(id)
}

// NextAddress returns the lowest free device address in the tunnel network
// of gateway.
func NextAddress(gateway netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	taken := map[netip.Addr]bool{gateway.Addr(): true}
	for _, a := range used {
		taken[a] = true
	}
	network := gateway.Masked()
	last := LastAddr(network)
	for a := network.Addr().Next(); a.IsValid() && network.Contains(a) && a != last; a = a.Next() {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("the tunnel network %s has no free address", network)
}

// LastAddr is the last address of a network (its broadcast address).
func LastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Check validates the configuration without starting anything.
func (c *Conf) Check() error {
	_, err := c.build()
	return err
}

func (c *Conf) usesMambaKey() bool { return c.MambaPort != 0 || c.CobraPort != 0 || c.Krait }

// built is a checked configuration in the form the server runs it.
type built struct {
	id    tls.Certificate
	knock auth.KnockKey
	mkey  mamba.Key
	mtu   int
	cc    transport.Congestion
	gw    netip.Prefix
	devs  []auth.Device
	// params by pin, Mamba devices by key, and each device as configured by
	// its name and its address.
	params map[string]tunnel.Params
	mdevs  map[mamba.Key]auth.Device
	byName map[string]Device
	byAddr map[netip.Addr]Device
}

func (c *Conf) build() (*built, error) {
	b := &built{gw: c.Address, params: map[string]tunnel.Params{}, mdevs: map[mamba.Key]auth.Device{}, byName: map[string]Device{}, byAddr: map[netip.Addr]Device{}}
	var err error
	if b.id, err = tls.X509KeyPair([]byte(c.Cert), []byte(c.Key)); err != nil {
		return nil, fmt.Errorf("the server's key: %w", err)
	}
	if b.knock, err = auth.ParseKnockKey(c.KnockKey); err != nil {
		return nil, errors.New("no valid knock key")
	}
	if b.mtu, err = snakeyconf.CheckMTU(c.MTU); err != nil {
		return nil, err
	}
	if b.cc, err = transport.ParseCongestion(c.Congestion); err != nil {
		return nil, err
	}
	if c.NoViper && !c.WS && !c.usesMambaKey() {
		return nil, ErrNoProtocol
	}
	if c.usesMambaKey() {
		if b.mkey, err = mamba.ParseKey(c.MambaKey); err != nil {
			return nil, errors.New("no valid Mamba key for the server")
		}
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
	if !c.Address.IsValid() || !c.Address.Addr().Is4() || c.Address.Bits() < 16 || c.Address.Bits() > 30 {
		return nil, errors.New("the tunnel network must be an IPv4 address with a prefix length of 16 to 30, like 10.99.0.1/24")
	}
	network := c.Address.Masked()
	routes := c.Routes
	if len(routes) == 0 {
		routes = []netip.Prefix{network}
	}
	self := c.Self
	if self == "" {
		self = "the server"
	}
	used := map[netip.Addr]string{c.Address.Addr(): self}
	for _, d := range c.Devices {
		if d.Name == "" {
			return nil, errors.New("a device has no name")
		}
		if _, dup := b.byName[d.Name]; dup {
			return nil, fmt.Errorf("two devices are named %q", d.Name)
		}
		if !auth.ValidPin(d.Pin) {
			return nil, fmt.Errorf("device %q: the pin is not valid (copy it as the device shows it)", d.Name)
		}
		if _, dup := b.params[d.Pin]; dup {
			return nil, fmt.Errorf("device %q repeats the pin of another device", d.Name)
		}
		if who, dup := used[d.Address]; dup {
			return nil, fmt.Errorf("device %q: address %s is already used by %s", d.Name, d.Address, who)
		}
		if !network.Contains(d.Address) || d.Address == network.Addr() {
			return nil, fmt.Errorf("device %q: address %s is outside the tunnel network %s", d.Name, d.Address, network)
		}
		used[d.Address] = "device " + d.Name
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
			Addresses: []netip.Prefix{netip.PrefixFrom(d.Address, d.Address.BitLen())},
			Routes:    routes,
			DNS:       c.DNS,
		}
		b.byName[d.Name], b.byAddr[d.Address] = d, d
	}
	return b, nil
}

// Invite is the line devices are set up with: host is the name or address
// they dial. With Krait there need not be one: the invite then offers only
// Krait, and says if there is more ("partial"), so that a device paired
// nearby keeps the addresses it has for the rest.
func (c *Conf) Invite(host string) (string, error) {
	pin, err := PinOf(c.Cert, c.Key)
	if err != nil {
		return "", err
	}
	if host == "" && !c.Krait {
		return "", ErrNoHost
	}
	inv := snakeyconf.Invite{Version: 1, ServerPin: pin}
	e := &inv.Endpoints
	e.Order = []string{}
	add := func(name string) { e.Order = append(e.Order, name) }
	var key mamba.Key
	if c.usesMambaKey() {
		if key, err = mamba.ParseKey(c.MambaKey); err != nil {
			return "", errors.New("no valid Mamba key for the server")
		}
		pub, err := mamba.PublicKey(key)
		if err != nil {
			return "", err
		}
		inv.MambaKey = pub.String() // with no host there is Krait
	}
	if !c.NoViper {
		inv.KnockKey = c.KnockKey
	}
	if host == "" {
		e.Partial = c.MambaPort != 0 || c.CobraPort != 0 || !c.NoViper || c.WS
	}
	if c.MambaPort != 0 && host != "" {
		e.MambaAddr = net.JoinHostPort(host, strconv.Itoa(c.MambaPort))
		add("mamba")
	}
	if c.Krait {
		e.KraitMeet, e.KraitRoom, e.KraitSTUN = c.KraitMeet, krait.Room(key), c.KraitSTUN
		add("krait")
	}
	if c.CobraPort != 0 && host != "" {
		e.CobraAddr = net.JoinHostPort(host, strconv.Itoa(c.CobraPort))
		add("cobra")
	}
	hp := net.JoinHostPort(host, strconv.Itoa(c.Port))
	if !c.NoViper && host != "" {
		e.QUICAddr = hp
		add("quic")
	}
	if c.WS && host != "" {
		e.WSURL, e.PinOuter = "wss://"+hp+c.WSPath, true
		add("ws")
	}
	return inv.String(), nil
}
