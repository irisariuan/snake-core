package daemon

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/config"
)

// clientNets are the networks of the VPN servers that are on in c.
func clientNets(c *config.Server) []netip.Prefix {
	var nets []netip.Prefix
	if c == nil {
		return nil
	}
	if c.On {
		a := c.Address
		if a == "" {
			a = config.DefaultServerAddress
		}
		if p, err := netip.ParsePrefix(a); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	if c.OpenVPN.On {
		if p, err := c.OpenVPN.OpenVPNNet(); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	if c.WireGuard.On {
		if p, err := c.WireGuard.WireGuardNet(); err == nil {
			nets = append(nets, p.Masked())
		}
	}
	return nets
}

// isClient: a is in the network of a VPN server that is on (engine's
// SetClients). By the configuration, not by what runs now: a connection
// let through while openvpn starts again would reach the client once
// its interface is back.
func (d *Daemon) isClient(a netip.Addr) bool {
	nets := d.clientNets.Load()
	if nets == nil {
		return false
	}
	for _, p := range *nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// changeClientNets makes the networks those of old and c until done is
// called (the servers of both may run meanwhile), then c's alone.
func (d *Daemon) changeClientNets(old, c *config.Server) (done func()) {
	next := clientNets(c)
	both := append(clientNets(old), next...)
	d.clientNets.Store(&both)
	return func() { d.clientNets.Store(&next) }
}
