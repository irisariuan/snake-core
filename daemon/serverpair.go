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
	mu sync.Mutex
	w  *snakey.Waiting
}

// PairWait starts waiting for a device; name, if set, is the name to
// add it under (otherwise its own). A wait already running is stopped.
func (d *Daemon) PairWait(name string) (snakey.PairStatus, error) {
	name = strings.TrimSpace(name)
	if strings.ContainsAny(name, "\n\r\t") {
		return snakey.PairStatus{}, errors.New("a name is one line")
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
	o := snakey.WaitOptions{Name: host, Listen: d.pairListen, Addrs: pairAddrs(c), Control: control}
	if d.pairListen != "" {
		o.Name = "" // tests: no mDNS
	}
	w, err := snakey.WaitForDevice(o, func(dev pair.Device, at string) (string, string, error) {
		return d.addPaired(dev, name, at)
	})
	if err != nil {
		return snakey.PairStatus{}, err
	}
	d.waits.w = w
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

// stopPairing ends a wait (the helper closes).
func (d *Daemon) stopPairing() {
	d.waits.mu.Lock()
	w := d.waits.w
	d.waits.mu.Unlock()
	if w != nil {
		w.Cancel()
		w.Wait()
	}
}

// addPaired adds a paired device to the server and returns the name it
// was added under and its invite. The invite names the server by its
// host, or else by the address the device reached it at.
func (d *Daemon) addPaired(dev pair.Device, name, at string) (string, string, error) {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	cur := d.srvConf
	d.mu.Unlock()
	if cur == nil || !cur.On {
		return "", "", errors.New("the server was switched off")
	}
	if name == "" {
		name = freeName(cur, dev.Name)
	} else if nameTaken(cur, name) {
		return "", "", fmt.Errorf("a device is already called %q", name)
	}
	c := *cur
	c.Devices = append(slices.Clone(cur.Devices), config.ServerDevice{Name: name, Pin: dev.Pin, MambaKey: dev.MambaKey})
	if c.MambaPort == 0 && c.CobraPort == 0 {
		c.Devices[len(c.Devices)-1].MambaKey = "" // a device always sends one
	}
	if err := d.setServerLocked(&c); err != nil {
		return "", "", err
	}
	host := c.Host
	if host == "" {
		host = at
	}
	inv, err := server.Invite(&c, host)
	if err != nil {
		return "", "", err
	}
	return name, inv, nil
}

// nameTaken: device names are unique, ignoring case, across the server's
// devices and gateway mode's.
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
	return false
}

// freeName is the device's own name, or the first of name-2, name-3, …
// that is free; "device" if it sent none that fits.
func freeName(c *config.Server, name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 || strings.ContainsAny(name, "\n\r\t") {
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
