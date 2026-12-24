package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing a device with this computer's snakey server by icons: the
// server waits for one device at a time (snakeypair.Waiting); the apps show
// the addresses, the QR code and the icons to enter on the device. For a
// device of an older version they show icons to compare and pass the
// person's answer.

// PairWait starts waiting for a device; name, if set, is the name to
// add it under (otherwise its own); enter says that the app shows the
// icons to enter on the device. A wait already running is stopped.
func (d *Daemon) PairWait(name string, enter bool) (snakeypair.Status, error) {
	name = strings.TrimSpace(name)
	if name != "" && !snakeypair.GoodName(name) {
		return snakeypair.Status{}, snakeypair.ErrBadName
	}
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	if c == nil || !c.On {
		return snakeypair.Status{}, errors.New("switch the snakey server on first")
	}
	if name != "" && nameTaken(c, name) {
		return snakeypair.Status{}, fmt.Errorf("a device is already called %q", name)
	}
	on := func() error {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.srvConf == nil || !d.srvConf.On {
			return errors.New("the snakey server was switched off")
		}
		return nil
	}
	o := d.waitOptions(c, localOnly(c))
	o.Enter = enter
	return d.waits.Start(o, on, func(dev pair.Device, at string) (string, string, func(), error) {
		return d.addPaired(dev, name, at)
	})
}

// waitOptions say how to wait for a device; c says which networks are this
// computer's own.
func (d *Daemon) waitOptions(c *config.Server, allow func(netip.Addr) bool) snakeypair.WaitOptions {
	o := snakeypair.WaitOptions{Name: computerName(), Listen: d.pairListen, Addrs: pairAddrs(c), Control: d.listenControl(), Allow: allow}
	if d.pairListen != "" {
		o.Name = "" // tests: no mDNS
	}
	return o
}

// listenControl keeps a listening socket outside the capture (nil: nothing
// to do).
func (d *Daemon) listenControl() func(network, address string, c syscall.RawConn) error {
	if lc, ok := d.sys.(platform.ListenControl); ok {
		return lc.ListenControl
	}
	return nil
}

// PairStatus is the pairing in progress (or the last one).
func (d *Daemon) PairStatus(id string) (snakeypair.Status, error) {
	return d.waits.Status(pair.Tunnel, id)
}

// PairAnswer passes the person's verdict on an older device's icons.
func (d *Daemon) PairAnswer(id string, match bool) (snakeypair.Status, error) {
	return d.waits.Answer(pair.Tunnel, id, match)
}

// PairCancel stops waiting.
func (d *Daemon) PairCancel(id string) (snakeypair.Status, error) {
	return d.waits.Cancel(pair.Tunnel, id)
}

// addPaired adds a paired device to the server and returns the name it
// was added under, its invite and how to remove it again. The invite
// names the server by its host, or else by the address the device
// reached it at.
func (d *Daemon) addPaired(dev pair.Device, name, at string) (string, string, func(), error) {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	cur := d.srvConf
	d.mu.Unlock()
	if cur == nil || !cur.On {
		return "", "", nil, errors.New("the server was switched off")
	}
	if name == "" {
		name = freeName(cur, dev.Name)
	} else if nameTaken(cur, name) {
		return "", "", nil, fmt.Errorf("a device is already called %q", name)
	}
	c := cloneServer(cur)
	added := config.ServerDevice{Name: name, Pin: dev.Pin, MambaKey: dev.MambaKey}
	if !c.UsesMambaKey() {
		added.MambaKey = "" // a device always sends one
	}
	c.Devices = append(c.Devices, added)
	if err := d.setServerLocked(c); err != nil && !d.saved(c) {
		return "", "", nil, err
	} else if err != nil {
		// Saved: the device is let in. What did not start (gateway mode,
		// the OpenVPN server) says so in its status.
		d.logf("%v", err)
	}
	host := c.Host
	if host == "" {
		host = at
	}
	// undoLocked removes the device again, with d.srvMu held.
	undoLocked := func() {
		d.mu.Lock()
		cur := d.srvConf
		d.mu.Unlock()
		if cur == nil {
			return
		}
		c := cloneServer(cur)
		c.Devices = slices.DeleteFunc(c.Devices, func(x config.ServerDevice) bool { return x.Name == name && x.Pin == added.Pin })
		if len(c.Devices) == len(cur.Devices) {
			return
		}
		if err := d.setServerLocked(c); err != nil && !d.saved(c) {
			d.logf("snakey server: could not remove %s again: %v", name, err)
		}
	}
	undo := func() {
		d.srvMu.Lock()
		defer d.srvMu.Unlock()
		undoLocked()
	}
	inv, err := server.Invite(c, host)
	if err != nil {
		undoLocked()
		return "", "", nil, err
	}
	return name, inv, undo, nil
}

// cloneServer copies c deeply enough to change and save it while the
// running one is read.
func cloneServer(c *config.Server) *config.Server {
	n := *c
	n.Routes = slices.Clone(c.Routes)
	n.KraitSTUN = slices.Clone(c.KraitSTUN)
	n.Devices = slices.Clone(c.Devices)
	n.Gateway.Devices = slices.Clone(c.Gateway.Devices)
	n.WireGuard.Clients = slices.Clone(c.WireGuard.Clients)
	n.OpenVPN.Clients = slices.Clone(c.OpenVPN.Clients)
	n.OpenVPN.Revoked = slices.Clone(c.OpenVPN.Revoked)
	if c.Gateway.Home != nil {
		h := *c.Gateway.Home
		n.Gateway.Home = &h
	}
	return &n
}

// nameTaken: device names are unique, ignoring case, across the server's
// devices, gateway mode's and the OpenVPN and WireGuard servers' clients.
func nameTaken(c *config.Server, name string) bool {
	for _, x := range c.Devices {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	for _, x := range c.Gateway.Devices {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	for _, x := range c.OpenVPN.Clients {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	for _, x := range c.WireGuard.Clients {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	return false
}

// freeName is the device's own name, or the first of name-2, name-3, …
// that is free; "device" if it sent none that fits.
func freeName(c *config.Server, name string) string {
	name = strings.TrimSpace(name)
	if name == "" || !snakeypair.GoodName(name) {
		name = "device"
	}
	if !nameTaken(c, name) {
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s-%d", name, i)
		if !nameTaken(c, n) {
			return n
		}
	}
}

// servedNets are the networks of the devices c's servers let in: those
// that are on or have devices.
func servedNets(c *config.Server) []netip.Prefix {
	var out []netip.Prefix
	if c.On || len(c.Devices) > 0 {
		tun, _ := netip.ParsePrefix(c.Address)
		if !tun.IsValid() {
			tun, _ = netip.ParsePrefix(config.DefaultServerAddress)
		}
		out = append(out, tun.Masked())
	}
	if c.OpenVPN.On || len(c.OpenVPN.Clients) > 0 {
		if p, err := c.OpenVPN.OpenVPNNet(); err == nil {
			out = append(out, p)
		}
	}
	if c.WireGuard.On || len(c.WireGuard.Clients) > 0 {
		if p, err := c.WireGuard.WireGuardNet(); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// localOnly: devices pair (and controllers connect) from this computer's
// networks only, IPv4 private, link-local or loopback addresses and IPv6
// unique local or loopback ones, never from the capture's or a network
// this computer serves (a device already connected through it).
func localOnly(c *config.Server) func(netip.Addr) bool {
	served := servedNets(c)
	return func(a netip.Addr) bool {
		a = a.Unmap()
		if platform.Addr4.Contains(a) || platform.Addr6.Contains(a) ||
			slices.ContainsFunc(served, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return false
		}
		if a.Is4() {
			return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback()
		}
		// Not IPv6 link-local: the invite would name this computer by
		// an address with a zone only it understands.
		return a.IsPrivate() || a.IsLoopback()
	}
}

// pairAddrs are where devices on this computer's networks reach it: its
// private IPv4 addresses (not the capture's, nor those of the networks
// it serves), then the server's host.
func pairAddrs(c *config.Server) []string {
	var out []string
	served := servedNets(c)
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr()
		if !ip.Is4() || !ip.IsPrivate() || platform.Addr4.Contains(ip) ||
			slices.ContainsFunc(served, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		out = append(out, ip.String())
	}
	if h := strings.TrimSpace(c.Host); h != "" && !slices.Contains(out, h) {
		out = append(out, h)
	}
	return out
}
