package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Server is the snakey server this computer runs for other devices, as
// a router does: they connect with Mamba, Krait, Cobra, Viper or Boa, and their
// connections go through this device's policies (match them with
// device:NAME app rules). Package server runs it; the keys are made
// there when the server is first switched on.
//
// It is kept in a file of its own beside the configuration
// (ServerPath), not in Config: apps that predate it would drop it when
// they save the configuration, and its private keys stay out of what
// GET /v1/config hands every app.
type Server struct {
	On bool `json:"on"`
	// Host is the name or address devices dial, put into the invite.
	Host string `json:"host,omitempty"`
	// Cert and Key are the server's key pair (PEM), KnockKey Viper's
	// knock secret, MambaKey the private key of Mamba, Krait and
	// Cobra.
	Cert     string `json:"cert,omitempty"`
	Key      string `json:"key,omitempty"`
	KnockKey string `json:"knock_key,omitempty"`
	MambaKey string `json:"mamba_key,omitempty"`
	// Port is Viper's UDP port and, with WS, Boa's TCP port. NoViper
	// leaves Viper off.
	Port    int  `json:"port,omitempty"`
	NoViper bool `json:"no_viper,omitempty"`
	WS      bool `json:"ws,omitempty"`
	// WSPath is Boa's secret path (made when Boa is switched on).
	WSPath string `json:"ws_path,omitempty"`
	// MambaPort and CobraPort: 0 leaves that protocol off.
	MambaPort int `json:"mamba_port,omitempty"`
	CobraPort int `json:"cobra_port,omitempty"`
	// Krait lets devices connect with no port open or forwarded: both
	// sides find each other through the meeting point at KraitMeet
	// (https://…), which carries no traffic. KraitSTUN are the servers
	// that tell a side its public address, host:port (none: Cloudflare's).
	// Krait is always written: a PUT without it comes from an app that
	// does not know Krait, and changes nothing about it.
	Krait     bool     `json:"krait"`
	KraitMeet string   `json:"krait_meet,omitempty"`
	KraitSTUN []string `json:"krait_stun,omitempty"`
	// Passthrough: Mamba, Krait and Cobra encrypt only the headers of packets
	// that are already encrypted (TLS, QUIC). Off by default.
	Passthrough bool `json:"passthrough,omitempty"`
	// Congestion is Viper's congestion control for what the server
	// sends: "" or "none", or "bbr".
	Congestion string `json:"congestion,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
	// Address is the server's own address in the tunnel network with
	// the network's prefix length ("" : DefaultServerAddress).
	Address string `json:"address,omitempty"`
	// Routes are the networks devices send through the server (none:
	// everything, 0.0.0.0/0).
	Routes  []string       `json:"routes,omitempty"`
	Devices []ServerDevice `json:"devices,omitempty"`
	// Gateway is gateway mode, apart from the snakey server (On does not
	// switch it).
	Gateway Gateway `json:"gateway"`
	// OpenVPN is the OpenVPN server (package ovpnsrv), apart from the
	// snakey server too.
	OpenVPN OpenVPN `json:"openvpn"`
	// WireGuard is the WireGuard server (package server), apart from the
	// snakey server too.
	WireGuard WireGuard `json:"wireguard"`
	// AllowSleep lets the computer sleep while it serves other devices
	// (package keepawake); by default it is kept awake.
	AllowSleep bool `json:"allow_sleep,omitempty"`
}

// OpenVPN is an OpenVPN 2 server this computer runs (the openvpn
// program) for devices with any OpenVPN app: each gets a profile with a
// certificate of its own and a fixed address, by which its connections
// are named (device:NAME rules), as gateway mode's devices are.
type OpenVPN struct {
	On bool `json:"on"`
	// Port is the UDP port (TCP with TCP); 0: DefaultOpenVPNPort.
	Port int  `json:"port,omitempty"`
	TCP  bool `json:"tcp,omitempty"`
	// Network is the clients' IPv4 network, the server first in it
	// ("": DefaultOpenVPNNetwork).
	Network string `json:"network,omitempty"`
	// CA and CAKey sign the server's and the clients' certificates;
	// Cert and Key are the server's, TLSCrypt the key that hides the
	// handshake (made when the server is first switched on).
	CA       string          `json:"ca,omitempty"`
	CAKey    string          `json:"ca_key,omitempty"`
	Cert     string          `json:"cert,omitempty"`
	Key      string          `json:"key,omitempty"`
	TLSCrypt string          `json:"tls_crypt,omitempty"`
	Clients  []OpenVPNClient `json:"clients,omitempty"`
	// Revoked are the certificate names of removed clients: they never
	// come back, also when an app sends an old list (KeepSecrets).
	Revoked []string `json:"revoked,omitempty"`
}

// OpenVPNClient is a device with an OpenVPN profile from this server.
// Only clients listed connect: a removed one's certificate is refused.
type OpenVPNClient struct {
	Name string `json:"name"`
	// CN is its certificate's common name (random, so that a name used
	// again does not take an old certificate back).
	CN      string `json:"cn"`
	Address string `json:"address"`
}

// WireGuard is a WireGuard server this computer runs inside the helper,
// for devices with any WireGuard app: each has a key and a fixed address
// of its own, by which its connections are named (device:NAME rules).
type WireGuard struct {
	On bool `json:"on"`
	// Port is the UDP port; 0: DefaultWireGuardPort.
	Port int `json:"port,omitempty"`
	// Network is the clients' IPv4 network, the server first in it
	// ("": DefaultWireGuardNetwork).
	Network string `json:"network,omitempty"`
	// PrivateKey is the server's (made when it is first needed).
	PrivateKey string            `json:"private_key,omitempty"`
	Clients    []WireGuardClient `json:"clients,omitempty"`
	// LastAddress is the address given out last. The next client gets
	// one after it, not one just freed: what was still on its way to a
	// removed client must not reach another.
	LastAddress string `json:"last_address,omitempty"`
}

// WireGuardClient is a device the WireGuard server lets in. Its private
// key is not kept: it was in the configuration handed out once.
type WireGuardClient struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
}

const (
	DefaultWireGuardPort    = 51820
	DefaultWireGuardNetwork = "10.97.0.0/24"
)

const (
	DefaultOpenVPNPort    = 1194
	DefaultOpenVPNNetwork = "10.99.0.0/24"
)

// Gateway mode: devices without the app (a TV, a games console) set
// this computer's address as their gateway (router) and DNS4
// (198.18.0.2) as their DNS server. Their connections then go through
// this computer's policies like its own, each named as a device (match
// it with a device:NAME app rule).
type Gateway struct {
	On bool `json:"on"`
	// Interface is the network interface the devices are on (""
	// : the real network's, the one with the default route).
	Interface string `json:"interface,omitempty"`
	// Devices names devices by their address. Others on the interface's
	// network are named by their address ("192.168.1.23").
	Devices []GatewayDevice `json:"devices,omitempty"`
	// Home is the network gateway mode was switched on at, recorded
	// then (by the helper) when Interface is "". On another network
	// (a café's) it pauses: strangers there may not use the tunnels.
	Home *GatewayHome `json:"home,omitempty"`
}

// GatewayHome tells the home network apart: its IPv4 network, its
// router's address and, where known, the router's hardware address.
type GatewayHome struct {
	Network string `json:"network"`
	Router  string `json:"router"`
	MAC     string `json:"mac,omitempty"`
}

// GatewayDevice names a device of gateway mode.
type GatewayDevice struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// ServerDevice is a device the server lets in.
type ServerDevice struct {
	Name string `json:"name"`
	// Pin is the device's key pin, MambaKey its Mamba public key (""
	// keeps it off Mamba, Krait and Cobra).
	Pin      string `json:"pin"`
	MambaKey string `json:"mamba_key,omitempty"`
	// Address is its tunnel address ("": the next free one, given when
	// the configuration is saved).
	Address string `json:"address,omitempty"`
}

// DefaultServerAddress is the server's tunnel address when none is set:
// another network than the router's snakey server (10.99.0.1/24), so a
// device can use both.
const DefaultServerAddress = "10.98.0.1/24"

// Defaults for a server switched on with nothing else set.
const (
	DefaultServerPort      = 4443
	DefaultServerMambaPort = 7443
)

// DeviceNames are the names of the devices this server knows, whichever way
// they connect. Several can have the same.
func (c *Server) DeviceNames() (out []string) {
	for _, d := range c.Devices {
		out = append(out, d.Name)
	}
	for _, d := range c.OpenVPN.Clients {
		out = append(out, d.Name)
	}
	for _, d := range c.WireGuard.Clients {
		out = append(out, d.Name)
	}
	for _, d := range c.Gateway.Devices {
		out = append(out, d.Name)
	}
	return out
}

// Knows reports whether device: rules and share= know a device as v: by its
// name, one of gateway mode without a name by its address.
func (c *Server) Knows(v string) bool {
	if slices.ContainsFunc(c.DeviceNames(), func(n string) bool { return strings.EqualFold(n, v) }) {
		return true
	}
	a, err := netip.ParseAddr(v)
	return err == nil && c.Gateway.On && !slices.ContainsFunc(c.Gateway.Devices, func(d GatewayDevice) bool {
		has, err := netip.ParseAddr(d.Address)
		return err == nil && has.Unmap() == a.Unmap()
	})
}

// ServerPath is the server's file beside the configuration at path.
func ServerPath(path string) string { return filepath.Join(filepath.Dir(path), "server.json") }

// LoadServer reads the server's file; a missing file is no server (nil).
func LoadServer(path string) (*Server, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Server
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// Save writes the server's file, readable by its owner only (it holds
// the server's private keys).
func (s *Server) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".server-*.json")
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

// UsesMambaKey: a protocol is on that knows devices by their Mamba key.
func (s *Server) UsesMambaKey() bool { return s.MambaPort != 0 || s.CobraPort != 0 || s.Krait }

// Public is the server without its private keys, for apps.
func (s Server) Public() Server {
	s.Key, s.KnockKey, s.MambaKey = "", "", ""
	s.OpenVPN.CAKey, s.OpenVPN.Key, s.OpenVPN.TLSCrypt = "", "", ""
	s.OpenVPN.Clients = append([]OpenVPNClient(nil), s.OpenVPN.Clients...)
	s.OpenVPN.Revoked = append([]string(nil), s.OpenVPN.Revoked...)
	s.WireGuard.PrivateKey = ""
	s.WireGuard.Clients = append([]WireGuardClient(nil), s.WireGuard.Clients...)
	s.Gateway.Devices = append([]GatewayDevice(nil), s.Gateway.Devices...)
	s.Devices = append([]ServerDevice(nil), s.Devices...)
	s.Routes = append([]string(nil), s.Routes...)
	s.KraitSTUN = append([]string(nil), s.KraitSTUN...)
	return s
}

// DropSecrets forgets every key and secret s came with, so KeepSecrets
// brings back the ones in use: who may change the settings from another
// device never sets them.
func (s *Server) DropSecrets() {
	s.Cert, s.Key, s.KnockKey, s.MambaKey, s.WSPath = "", "", "", "", ""
	o := &s.OpenVPN
	o.CA, o.CAKey, o.Cert, o.Key, o.TLSCrypt = "", "", "", "", ""
	s.WireGuard.PrivateKey = ""
}

// KeepSecrets fills the keys s lacks from old: an app sends the server
// back without them (Public).
func (s *Server) KeepSecrets(old *Server) {
	if old == nil {
		return
	}
	if s.Key == "" && s.Cert == old.Cert {
		s.Key = old.Key
	}
	if s.Cert == "" && s.Key == "" {
		s.Cert, s.Key = old.Cert, old.Key
	}
	if s.KnockKey == "" {
		s.KnockKey = old.KnockKey
	}
	if s.MambaKey == "" {
		s.MambaKey = old.MambaKey
	}
	if s.WSPath == "" {
		s.WSPath = old.WSPath
	}
	if s.WireGuard.PrivateKey == "" {
		s.WireGuard.PrivateKey = old.WireGuard.PrivateKey
	}
	// OpenVPN's keys go with its CA: kept when the app sends the same
	// (or none).
	o, oo := &s.OpenVPN, &old.OpenVPN
	// A client that was there and is not now is removed for good.
	revoked := map[string]bool{}
	for _, cn := range append(slices.Clone(oo.Revoked), o.Revoked...) {
		revoked[cn] = true
	}
	now := map[string]bool{}
	for _, c := range o.Clients {
		now[c.CN] = true
	}
	for _, c := range oo.Clients {
		if !now[c.CN] {
			revoked[c.CN] = true
		}
	}
	// A new list: s.Revoked may be shared with another copy.
	o.Revoked = nil
	if len(revoked) > 0 {
		o.Revoked = slices.Sorted(maps.Keys(revoked))
	}
	if o.CA == "" || o.CA == oo.CA {
		o.CA, o.CAKey = oo.CA, oo.CAKey
		if o.Cert == "" || o.Cert == oo.Cert {
			o.Cert, o.Key = oo.Cert, oo.Key
		}
		if o.TLSCrypt == "" {
			o.TLSCrypt = oo.TLSCrypt
		}
	}
}

// Validate checks what can be checked without the keys (package server
// checks the rest).
func (s *Server) Validate() error {
	if s == nil {
		return nil
	}
	s.Host = strings.TrimSpace(s.Host)
	if strings.ContainsAny(s.Host, "/ ") || strings.Count(s.Host, ":") == 1 || strings.HasPrefix(s.Host, "[") {
		return fmt.Errorf("server: host %q: write a name or an address without a port (the ports are set apart)", s.Host)
	}
	addr := s.Address
	if addr == "" {
		addr = DefaultServerAddress
	}
	gw, err := netip.ParsePrefix(addr)
	if err != nil || !gw.Addr().Is4() || gw.Bits() < 16 || gw.Bits() > 30 || gw.Addr() == gw.Masked().Addr() {
		return fmt.Errorf("server: the tunnel network must be an IPv4 address with a prefix length of 16 to 30, like %s", DefaultServerAddress)
	}
	for _, r := range s.Routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("server: route %q is not an IPv4 network like 192.168.1.0/24 (devices get IPv4 addresses only)", r)
		}
	}
	names := map[string]bool{}
	for i, d := range s.Devices {
		n := strings.TrimSpace(d.Name)
		if n == "" {
			return fmt.Errorf("server: device %d has no name", i+1)
		}
		if strings.ContainsAny(n, "\n\r\t") {
			return fmt.Errorf("server: device %q: a name is one line", n)
		}
		if names[strings.ToLower(n)] {
			return fmt.Errorf("server: two devices are called %q", n)
		}
		names[strings.ToLower(n)] = true
		s.Devices[i].Name = n
		if d.Address != "" {
			if _, err := netip.ParseAddr(d.Address); err != nil {
				return fmt.Errorf("server: device %q: address %q is not an IPv4 address", n, d.Address)
			}
		}
	}
	g := &s.Gateway
	g.Interface = strings.TrimSpace(g.Interface)
	// Windows names interfaces with spaces ("Ethernet 2"); the systems
	// that cannot have one refuse it when gateway mode starts.
	if strings.ContainsAny(g.Interface, "/\n\r\t") {
		return fmt.Errorf("gateway: %q is not an interface name", g.Interface)
	}
	if g.Interface == "lo" || strings.HasPrefix(g.Interface, "lo0") {
		return fmt.Errorf("gateway: %s is the loopback interface", g.Interface)
	}
	addrs := map[netip.Addr]bool{}
	for i, d := range g.Devices {
		n := strings.TrimSpace(d.Name)
		if n == "" {
			return fmt.Errorf("gateway: device %d has no name", i+1)
		}
		if strings.ContainsAny(n, "\n\r\t") {
			return fmt.Errorf("gateway: device %q: a name is one line", n)
		}
		// One name space with the server's devices: a device:NAME rule
		// must mean one device.
		if names[strings.ToLower(n)] {
			return fmt.Errorf("gateway: a device is already called %q", n)
		}
		names[strings.ToLower(n)] = true
		a, err := netip.ParseAddr(strings.TrimSpace(d.Address))
		if err != nil || !a.Is4() {
			return fmt.Errorf("gateway: device %q: %q is not an IPv4 address", n, d.Address)
		}
		if addrs[a] {
			return fmt.Errorf("gateway: two devices have the address %s", a)
		}
		addrs[a] = true
		g.Devices[i].Name, g.Devices[i].Address = n, a.String()
	}
	if err := s.OpenVPN.validate(names, gw.Masked(), addrs); err != nil {
		return err
	}
	nets := []netip.Prefix{gw.Masked()}
	if s.OpenVPN.On || len(s.OpenVPN.Clients) > 0 {
		p, _ := s.OpenVPN.OpenVPNNet() // validated
		nets = append(nets, p)
	}
	return s.WireGuard.validate(names, nets, addrs)
}

// WireGuardNet is the clients' network.
func (w *WireGuard) WireGuardNet() (netip.Prefix, error) {
	n := strings.TrimSpace(w.Network)
	if n == "" {
		n = DefaultWireGuardNetwork
	}
	p, err := netip.ParsePrefix(n)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 29 {
		return netip.Prefix{}, fmt.Errorf("wireguard: network %q is not an IPv4 network from /16 to /29 like %s", w.Network, DefaultWireGuardNetwork)
	}
	return p.Masked(), nil
}

// UDPPort is the port it listens on.
func (w *WireGuard) UDPPort() int {
	if w.Port == 0 {
		return DefaultWireGuardPort
	}
	return w.Port
}

// validate checks w; nets are the other servers' networks, which the
// clients' may not overlap (connections are named by their source
// address), nor hold gateway mode's devices' addresses.
func (w *WireGuard) validate(names map[string]bool, nets []netip.Prefix, gwDevs map[netip.Addr]bool) error {
	if w.Port < 0 || w.Port > 65535 {
		return fmt.Errorf("wireguard: port %d", w.Port)
	}
	p, err := w.WireGuardNet()
	if err != nil {
		return err
	}
	if !w.On && len(w.Clients) == 0 {
		// Not in use: its network is no one's, and a file from before
		// there was a WireGuard server may use it elsewhere.
		return nil
	}
	for _, n := range append([]netip.Prefix{captureNets}, nets...) {
		if p.Overlaps(n) {
			return fmt.Errorf("wireguard: the network %s overlaps %s, which is in use here: choose another", p, n)
		}
	}
	for a := range gwDevs {
		if p.Contains(a) {
			return fmt.Errorf("wireguard: the network %s holds gateway mode's device %s", p, a)
		}
	}
	srv, last := p.Addr().Next(), lastAddr(p)
	keys, addrs := map[string]bool{}, map[netip.Addr]bool{}
	for i, c := range w.Clients {
		n := strings.TrimSpace(c.Name)
		if n == "" || strings.ContainsAny(n, "\n\r\t") {
			return fmt.Errorf("wireguard: client %d: a name is one line", i+1)
		}
		if names[strings.ToLower(n)] {
			return fmt.Errorf("wireguard: a device is already called %q", n)
		}
		names[strings.ToLower(n)] = true
		if k, err := base64.StdEncoding.DecodeString(c.PublicKey); err != nil || len(k) != 32 {
			return fmt.Errorf("wireguard: client %q has no valid public key", n)
		} else if keys[string(k)] {
			return fmt.Errorf("wireguard: client %q repeats another client's key", n)
		} else {
			keys[string(k)] = true
		}
		a, err := netip.ParseAddr(strings.TrimSpace(c.Address))
		if err != nil || !p.Contains(a) || a == p.Addr() || a == srv || a == last || addrs[a] {
			return fmt.Errorf("wireguard: client %q: %q is not a free address in %s", n, c.Address, p)
		}
		addrs[a] = true
		w.Clients[i].Name, w.Clients[i].Address = n, a.String()
	}
	return nil
}

// OpenVPNNet is the clients' network.
func (o *OpenVPN) OpenVPNNet() (netip.Prefix, error) {
	n := strings.TrimSpace(o.Network)
	if n == "" {
		n = DefaultOpenVPNNetwork
	}
	p, err := netip.ParsePrefix(n)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 29 {
		return netip.Prefix{}, fmt.Errorf("openvpn: network %q is not an IPv4 network from /16 to /29 like %s", o.Network, DefaultOpenVPNNetwork)
	}
	return p.Masked(), nil
}

// OpenVPNServerAddr is the server's own address in the network: the
// first.
func (o *OpenVPN) OpenVPNServerAddr() netip.Addr {
	p, err := o.OpenVPNNet()
	if err != nil {
		return netip.Addr{}
	}
	return p.Addr().Next()
}

// captureNets are the helper's own addresses (the capture's, its DNS
// server's): no clients' network may hold them.
var captureNets = netip.MustParsePrefix("198.18.0.0/15")

// captureNets6 is the same for IPv6 (platform.DNS6).
var captureNets6 = netip.MustParsePrefix("fd53:6e61:6b65::/48")

// IsCapture reports whether a is one of the helper's own addresses.
func IsCapture(a netip.Addr) bool { return captureNets.Contains(a) || captureNets6.Contains(a) }

// validate checks o; tunnel is the snakey server's devices' network,
// which the clients' network may not overlap (connections are named by
// their source address), nor hold gateway mode's devices' addresses.
func (o *OpenVPN) validate(names map[string]bool, tunnel netip.Prefix, gwDevs map[netip.Addr]bool) error {
	if o.Port < 0 || o.Port > 65535 {
		return fmt.Errorf("openvpn: port %d", o.Port)
	}
	p, err := o.OpenVPNNet()
	if err != nil {
		return err
	}
	if p.Overlaps(captureNets) {
		return fmt.Errorf("openvpn: the network %s overlaps the helper's own %s", p, captureNets)
	}
	if p.Overlaps(tunnel) {
		return fmt.Errorf("openvpn: the network %s overlaps the snakey server's %s", p, tunnel)
	}
	for a := range gwDevs {
		if p.Contains(a) {
			return fmt.Errorf("openvpn: the network %s holds gateway mode's device %s", p, a)
		}
	}
	srv := p.Addr().Next()
	last := lastAddr(p)
	cns, addrs := map[string]bool{}, map[netip.Addr]bool{}
	for i, c := range o.Clients {
		n := strings.TrimSpace(c.Name)
		if n == "" || strings.ContainsAny(n, "\n\r\t") {
			return fmt.Errorf("openvpn: client %d: a name is one line", i+1)
		}
		if names[strings.ToLower(n)] {
			return fmt.Errorf("openvpn: a device is already called %q", n)
		}
		names[strings.ToLower(n)] = true
		// The common name is a file name (client-config-dir).
		if !validCN(c.CN) || cns[c.CN] || slices.Contains(o.Revoked, c.CN) {
			return fmt.Errorf("openvpn: client %q has no certificate name of its own", n)
		}
		cns[c.CN] = true
		a, err := netip.ParseAddr(strings.TrimSpace(c.Address))
		if err != nil || !p.Contains(a) || a == p.Addr() || a == srv || a == last || addrs[a] {
			return fmt.Errorf("openvpn: client %q: %q is not a free address in %s", n, c.Address, p)
		}
		addrs[a] = true
		o.Clients[i].Name, o.Clients[i].Address = n, a.String()
	}
	return nil
}

// validCN: lowercase letters and digits, 8 to 40 of them.
func validCN(cn string) bool {
	if len(cn) < 8 || len(cn) > 40 {
		return false
	}
	for _, r := range cn {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// lastAddr is a network's broadcast address.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}
