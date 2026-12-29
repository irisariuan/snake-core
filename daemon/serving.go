package daemon

import (
	"errors"
	"os"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/keepawake"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// While the computer serves other devices (the snakey server, gateway
// mode, the OpenVPN or the WireGuard server) it is kept awake, unless the server's
// configuration allows sleep, and on Windows the firewall lets devices
// reach the ports it serves on (package inbound).

// ServingRules are the firewall rules the helper keeps (Windows
// Firewall names).
var ServingRules = []string{
	"Snake server (UDP)", "Snake server (TCP)", "Snake OpenVPN server",
	"Snake pairing (TCP)", "Snake pairing (mDNS)", "Snake WireGuard server",
	"Snake control (TCP)", "Snake sync (TCP)",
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
	var ctl, sync *control.Config
	if d.ctl != nil {
		ctl = d.ctl.Config()
	}
	if d.sync != nil {
		sync = d.sync.Config()
	}
	rules := firewallRules(c, ctl, sync)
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
	d.holdAwake(nil)
	if d.rulesSet && len(d.rules) == 0 {
		return // none there
	}
	if err := setInbound(ServingRules, nil); err != nil {
		d.logf("%v", err)
	}
}

// wantsAwake: c serves and does not allow sleep.
func wantsAwake(c *config.Server) bool {
	return c != nil && !c.AllowSleep && (c.On || c.Gateway.On || c.OpenVPN.On || c.WireGuard.On)
}

// holdAwake keeps the computer awake if c wants it, and lets it sleep
// otherwise. A refused lock is tried again later. Called with d.srvMu
// held.
func (d *Daemon) holdAwake(c *config.Server) (awake bool, trouble string) {
	if d.awakeTimer != nil {
		d.awakeTimer.Stop()
		d.awakeTimer = nil
	}
	if !wantsAwake(c) {
		d.awake.Release()
		d.awakeTries = 0
		return false, ""
	}
	err := d.awake.Hold(awakeWhy)
	if err == nil {
		d.awakeTries = 0
		return true, ""
	}
	if d.awakeTries == 0 {
		d.logf("%v", err) // the first of a row; the status has the rest
	}
	if !errors.Is(err, keepawake.ErrCannot) {
		d.retryAwake()
	}
	return false, err.Error()
}

// retryAwake takes the lock anew later: after awakeRetry, then twice as
// long each time, up to 32 times that. Called with d.srvMu held.
func (d *Daemon) retryAwake() {
	d.awakeTimer = time.AfterFunc(awakeRetry<<min(d.awakeTries, 5), d.renewAwake)
	d.awakeTries++
}

// renewAwake takes the lock anew: after the computer woke, or after the
// lock was lost or refused.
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
	d.setAwakeStatus(d.holdAwake(c))
}

// lostAwake: what kept the computer awake ended by itself. The status
// says so, and the lock is taken again after a while.
func (d *Daemon) lostAwake() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	if d.servingClosed || !wantsAwake(c) || d.awake.Held() || d.awakeTimer != nil {
		return // not wanted any more, or taken care of meanwhile
	}
	d.logf("keep awake: the system's lock ended; trying again")
	d.setAwakeStatus(false, "keep awake: the system's lock ended; trying again")
	d.retryAwake()
}

func (d *Daemon) setAwakeStatus(awake bool, trouble string) {
	d.mu.Lock()
	d.servingSt.Awake, d.servingSt.AwakeError = awake, trouble
	d.mu.Unlock()
}

// startServing is the first serving, with the configuration the helper
// started with; it also removes the firewall rules a helper that died
// left. A SetServer that came first has done both.
func (d *Daemon) startServing() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	if !d.rulesSet {
		d.mu.Lock()
		c := d.srvConf
		d.mu.Unlock()
		d.serving(c)
	}
}

func sameRule(a, b inbound.Rule) bool {
	return a.Name == b.Name && a.Program == b.Program && a.TCP == b.TCP && a.Any == b.Any && a.RemoteIP == b.RemoteIP && a.LocalIP == b.LocalIP && slices.Equal(a.Ports, b.Ports)
}

// firewallRules are the inbound rules c, ctl and sync (any may be nil) need.
// The server's own ports are meant to be reached from anywhere (devices away
// from home), on every network profile (Windows puts new networks in Public);
// pairing, managing this computer and syncing through it only from the local
// network (localOnly refuses others too).
func firewallRules(c *config.Server, ctl, sync *control.Config) []inbound.Rule {
	var rules []inbound.Rule
	controlled, syncs := ctl != nil && ctl.On, sync != nil && sync.On
	if c == nil {
		c = &config.Server{}
	}
	if c.On || controlled || syncs {
		if self, err := os.Executable(); err == nil {
			rules = append(rules,
				inbound.Rule{Name: ServingRules[3], Program: self, TCP: true, Ports: []int{pair.Port}, RemoteIP: "LocalSubnet"},
				inbound.Rule{Name: ServingRules[4], Program: self, Ports: []int{5353}, RemoteIP: "LocalSubnet"})
			if controlled {
				rules = append(rules, inbound.Rule{Name: ServingRules[6], Program: self, TCP: true, Ports: []int{ctl.TCPPort()}, RemoteIP: "LocalSubnet"})
			}
			if syncs {
				rules = append(rules, inbound.Rule{Name: ServingRules[7], Program: self, TCP: true, Ports: []int{sync.TCPPort()}, RemoteIP: "LocalSubnet"})
			}
		}
	}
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
			rules = append(rules, udp, tcp)
		}
	}
	if o := c.OpenVPN; o.On {
		// The helper listens for openvpn (ovpnsrv's relay).
		self, err := os.Executable()
		if _, ferr := ovpnsrv.Find(); err == nil && ferr == nil {
			port := o.Port
			if port == 0 {
				port = config.DefaultOpenVPNPort
			}
			rules = append(rules, inbound.Rule{Name: ServingRules[2], Program: self, TCP: o.TCP, Ports: []int{port}})
		}
	}
	if c.WireGuard.On {
		if self, err := os.Executable(); err == nil {
			rules = append(rules, inbound.Rule{Name: ServingRules[5], Program: self, Ports: []int{c.WireGuard.UDPPort()}})
		}
	}
	return rules
}
