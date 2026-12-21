package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/snakey"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Pairing a device with this computer's snakey server by matching
// icons: the server waits for one device at a time (snakey.Waiting);
// the apps show the addresses, the QR code and then the icons, and
// pass the person's answer.

var errNoPairing = errors.New("no pairing in progress: start again")

type waitStore struct {
	mu     sync.Mutex
	w      *snakey.Waiting
	closed bool // the helper closes: no new wait
}

// PairWait starts waiting for a device; name, if set, is the name to
// add it under (otherwise its own). A wait already running is stopped.
func (d *Daemon) PairWait(name string) (snakey.PairStatus, error) {
	name = strings.TrimSpace(name)
	if name != "" && !goodName(name) {
		return snakey.PairStatus{}, errors.New("a device name is one line of up to 40 letters, without control characters")
	}
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	if c == nil || !c.On {
		return snakey.PairStatus{}, errors.New("switch the snakey server on first")
	}
	if name != "" && nameTaken(c, name) {
		return snakey.PairStatus{}, fmt.Errorf("a device is already called %q", name)
	}
	var control func(string, string, syscall.RawConn) error
	if lc, ok := d.sys.(platform.ListenControl); ok {
		control = lc.ListenControl
	}
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if host == "" {
		host = "snakey server"
	}
	d.waits.mu.Lock()
	defer d.waits.mu.Unlock()
	if old := d.waits.w; old != nil {
		old.Cancel()
		old.Wait()
	}
	if d.waits.closed {
		return snakey.PairStatus{}, ErrClosed
	}
	o := snakey.WaitOptions{Name: host, Listen: d.pairListen, Addrs: pairAddrs(c), Control: control, Allow: pairAllowed(c)}
	if d.pairListen != "" {
		o.Name = "" // tests: no mDNS
	}
	w, err := snakey.WaitForDevice(o, func(dev pair.Device, at string) (string, string, func(), error) {
		return d.addPaired(dev, name, at)
	})
	if err != nil {
		return snakey.PairStatus{}, err
	}
	d.waits.w = w
	// The server may have been switched off meanwhile: SetServer saves
	// that before it ends the wait, which needs d.waits.mu.
	d.mu.Lock()
	c = d.srvConf
	d.mu.Unlock()
	if c == nil || !c.On {
		w.Cancel()
		w.Wait()
		return snakey.PairStatus{}, errors.New("the snakey server was switched off")
	}
	return w.Status(), nil
}

// PairStatus is the pairing in progress (or the last one).
func (d *Daemon) PairStatus(id string) (snakey.PairStatus, error) {
	w := d.waitOf(id)
	if w == nil {
		return snakey.PairStatus{}, errNoPairing
	}
	return w.Status(), nil
}

// PairAnswer passes the person's verdict on the icons.
func (d *Daemon) PairAnswer(id string, match bool) (snakey.PairStatus, error) {
	w := d.waitOf(id)
	if w == nil {
		return snakey.PairStatus{}, errNoPairing
	}
	if err := w.Answer(match); err != nil {
		return w.Status(), err
	}
	return w.Status(), nil
}

// PairCancel stops waiting.
func (d *Daemon) PairCancel(id string) (snakey.PairStatus, error) {
	w := d.waitOf(id)
	if w == nil {
		return snakey.PairStatus{}, errNoPairing
	}
	w.Cancel()
	return w.Status(), nil
}

func (d *Daemon) waitOf(id string) *snakey.Waiting {
	d.waits.mu.Lock()
	defer d.waits.mu.Unlock()
	if d.waits.w == nil || (id != "" && d.waits.w.Status().ID != id) {
		return nil
	}
	return d.waits.w
}

// stopPairing ends a wait (the server is off, or with closing, the
// helper closes).
func (d *Daemon) stopPairing(closing bool) {
	d.waits.mu.Lock()
	w := d.waits.w
	if closing {
		d.waits.closed = true
	}
	d.waits.mu.Unlock()
	if w != nil {
		w.Cancel()
		w.Wait()
	}
}

// pairingNetworkChanged ends a wait whose socket is bound to the old
// network's interface (macOS, Windows).
func (d *Daemon) pairingNetworkChanged() {
	d.waits.mu.Lock()
	w := d.waits.w
	d.waits.mu.Unlock()
	if w != nil {
		w.Stop("the network changed: start again")
	}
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
	if c.MambaPort == 0 && c.CobraPort == 0 {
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

// goodName: a device name is one line of up to 40 characters, valid
// UTF-8, without control or formatting characters (bidi overrides
// among them), and not "." or "..", which a request's path cannot name.
func goodName(n string) bool {
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > 40 || n == "." || n == ".." {
		return false
	}
	for _, r := range n {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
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
	if name == "" || !goodName(name) {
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

// pairAllowed: devices pair from this computer's networks only, IPv4
// private, link-local or loopback addresses and IPv6 unique local or
// loopback ones, never from the capture's or the server's tunnel
// network (a device already connected through it).
func pairAllowed(c *config.Server) func(netip.Addr) bool {
	tun, _ := netip.ParsePrefix(c.Address)
	if !tun.IsValid() {
		tun, _ = netip.ParsePrefix(config.DefaultServerAddress)
	}
	tun = tun.Masked()
	return func(a netip.Addr) bool {
		a = a.Unmap()
		if platform.Addr4.Contains(a) || tun.Contains(a) || platform.Addr6.Contains(a) {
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
// private IPv4 addresses (not the capture's, nor the server's tunnel
// network's), then the server's host.
func pairAddrs(c *config.Server) []string {
	var out []string
	tun, _ := netip.ParsePrefix(c.Address)
	if !tun.IsValid() {
		tun, _ = netip.ParsePrefix(config.DefaultServerAddress)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr()
		if !ip.Is4() || !ip.IsPrivate() || platform.Addr4.Contains(ip) || tun.Masked().Contains(ip) {
			continue
		}
		out = append(out, ip.String())
	}
	if h := strings.TrimSpace(c.Host); h != "" && !slices.Contains(out, h) {
		out = append(out, h)
	}
	return out
}
