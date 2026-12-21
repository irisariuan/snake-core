package daemon

import (
	"os"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// While the computer serves other devices (the snakey server, gateway
// mode or the OpenVPN server) it is kept awake, unless the server's
// configuration allows sleep, and on Windows the firewall lets devices
// reach the ports it serves on (package inbound).

// ServingRules are the firewall rules the helper keeps (Windows
// Firewall names).
var ServingRules = []string{"Snake server (UDP)", "Snake server (TCP)", "Snake OpenVPN server"}

// ServingStatus is what keeping the computer awake and the firewall
// rules came to.
type ServingStatus struct {
	// Awake: the computer is kept awake.
	Awake bool `json:"awake"`
	// AwakeError says why it could not be.
	AwakeError string `json:"awake_error,omitempty"`
	// FirewallError says why the firewall rules could not be set.
	FirewallError string `json:"firewall_error,omitempty"`
}

// serving makes keeping awake and the firewall rules follow c (nil:
// nothing served).
func (d *Daemon) serving(c *config.Server) {
	on := c != nil && (c.On || c.Gateway.On || c.OpenVPN.On)
	var st ServingStatus
	if on && !c.AllowSleep {
		if err := d.awake.Hold("Snake serves other devices"); err != nil {
			st.AwakeError = err.Error()
			d.logf("%v", err)
		}
	} else {
		d.awake.Release()
	}
	st.Awake = d.awake.Held()
	if err := inbound.Set(ServingRules, firewallRules(c)); err != nil {
		st.FirewallError = err.Error()
		d.logf("%v", err)
	}
	d.mu.Lock()
	d.servingSt = st
	d.mu.Unlock()
}

// firewallRules are the inbound rules c needs.
func firewallRules(c *config.Server) []inbound.Rule {
	if c == nil {
		return nil
	}
	var rules []inbound.Rule
	if c.On {
		if self, err := os.Executable(); err == nil {
			udp := inbound.Rule{Name: ServingRules[0], Program: self}
			tcp := inbound.Rule{Name: ServingRules[1], Program: self, TCP: true}
			if !c.NoViper && c.Port > 0 {
				udp.Ports = append(udp.Ports, c.Port)
			}
			if c.WS && c.Port > 0 {
				tcp.Ports = append(tcp.Ports, c.Port)
			}
			if c.MambaPort > 0 {
				udp.Ports = append(udp.Ports, c.MambaPort)
			}
			if c.CobraPort > 0 {
				tcp.Ports = append(tcp.Ports, c.CobraPort)
			}
			// Pairing: nearby devices find the server by mDNS and
			// connect to it while it waits.
			udp.Ports = append(udp.Ports, 5353)
			tcp.Ports = append(tcp.Ports, pair.Port)
			rules = append(rules, udp, tcp)
		}
	}
	if o := c.OpenVPN; o.On {
		if bin, err := ovpnsrv.Find(); err == nil {
			port := o.Port
			if port == 0 {
				port = config.DefaultOpenVPNPort
			}
			rules = append(rules, inbound.Rule{Name: ServingRules[2], Program: bin, TCP: o.TCP, Ports: []int{port}})
		}
	}
	return rules
}
