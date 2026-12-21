package daemon

import (
	"os"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/keepawake"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// While the computer serves other devices (the snakey server, gateway
// mode or the OpenVPN server) it is kept awake, unless the server's
// configuration allows sleep, and on Windows the firewall lets devices
// reach the ports it serves on (package inbound).

// ServingRules are the firewall rules the helper keeps (Windows
// Firewall names).
var ServingRules = []string{
	"Snake server (UDP)", "Snake server (TCP)", "Snake OpenVPN server",
	"Snake pairing (TCP)", "Snake pairing (mDNS)",
}

// The system's side of serving; tests replace them (setting the real
// firewall or keeping a test machine awake is not theirs to do).
var (
	setInbound = inbound.Set
	newAwake   = func(lost func()) awaker { return &keepawake.Lock{Lost: lost} }
	awakeRetry = 30 * time.Second // until a lost lock is taken again
)

type awaker interface {
	Hold(why string) error
	Release()
	Held() bool
}

const awakeWhy = "Snake serves other devices"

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
// nothing served). Called with d.srvMu held; after Close it does
// nothing, so a late apply leaves no lock or rule behind.
func (d *Daemon) serving(c *config.Server) {
	if d.servingClosed {
		return
	}
	var st ServingStatus
	st.Awake, st.AwakeError = d.holdAwake(c)
	// Rules change only when they differ from the last ones set (each
	// change is several netsh runs); the first call clears what a
	// helper that died left.
	rules := firewallRules(c)
	if !d.rulesSet || !slices.EqualFunc(rules, d.rules, sameRule) {
		if err := setInbound(ServingRules, rules); err != nil {
			st.FirewallError = err.Error()
			d.logf("%v", err)
			d.rulesSet = false
		} else {
			d.rules, d.rulesSet = rules, true
		}
	}
	d.mu.Lock()
	d.servingSt = st
	d.mu.Unlock()
}

// stopServing lets the computer sleep and removes the firewall rules,
// for good (Close).
func (d *Daemon) stopServing() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.servingClosed = true
	d.awake.Release()
	if err := setInbound(ServingRules, nil); err != nil {
		d.logf("%v", err)
	}
}

// holdAwake keeps the computer awake if c serves and does not allow
// sleep, and lets it sleep otherwise.
func (d *Daemon) holdAwake(c *config.Server) (awake bool, trouble string) {
	if c == nil || c.AllowSleep || !(c.On || c.Gateway.On || c.OpenVPN.On) {
		d.awake.Release()
		return false, ""
	}
	if err := d.awake.Hold(awakeWhy); err != nil {
		d.logf("%v", err)
		return false, err.Error()
	}
	return true, ""
}

// renewAwake takes the lock anew: after the computer woke, or after the
// lock was lost.
func (d *Daemon) renewAwake() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	if d.servingClosed {
		return
	}
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	d.awake.Release()
	awake, trouble := d.holdAwake(c)
	d.mu.Lock()
	d.servingSt.Awake, d.servingSt.AwakeError = awake, trouble
	d.mu.Unlock()
}

// lostAwake: what kept the computer awake ended by itself. The status
// says so, and the lock is taken again after a while.
func (d *Daemon) lostAwake() {
	d.srvMu.Lock()
	lost := !d.servingClosed && !d.awake.Held() // not taken again meanwhile
	if lost {
		d.mu.Lock()
		d.servingSt.Awake, d.servingSt.AwakeError = false, "keep awake: the system's lock ended; trying again"
		d.mu.Unlock()
	}
	d.srvMu.Unlock()
	if !lost {
		return
	}
	d.logf("keep awake: the system's lock ended; trying again in %v", awakeRetry)
	time.Sleep(awakeRetry)
	d.renewAwake()
}

func sameRule(a, b inbound.Rule) bool {
	return a.Name == b.Name && a.Program == b.Program && a.TCP == b.TCP && a.RemoteIP == b.RemoteIP && slices.Equal(a.Ports, b.Ports)
}

// firewallRules are the inbound rules c needs. The server's own ports
// are meant to be reached from anywhere (devices away from home), on
// every network profile (Windows puts new networks in Public); pairing
// only from the local network (pairAllowed refuses others too).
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
			rules = append(rules, udp, tcp,
				inbound.Rule{Name: ServingRules[3], Program: self, TCP: true, Ports: []int{pair.Port}, RemoteIP: "LocalSubnet"},
				inbound.Rule{Name: ServingRules[4], Program: self, Ports: []int{5353}, RemoteIP: "LocalSubnet"})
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
