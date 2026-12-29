package daemon

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/irisariuan/snake-core/gateway"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The snakey server for other devices (package server): its devices'
// connections go through this device's engine and policies, named as
// the devices they come from. Its configuration is a file of its own
// (config.ServerPath).
//
// API:
//
//	GET /v1/server   -> {"config": server without private keys, "status": ...}
//	PUT /v1/server   server configuration -> the same; keys left out are kept
//
// The view has a "revision". A PUT with it in an If-Match header, or as
// ?revision=, is refused with 409 when the configuration changed since (another app, a
// device paired or removed): read again and redo the change.
//
// It runs while routing runs: stopped, the helper serves no one.
//
// The same file holds gateway mode (config.Gateway, package gateway),
// the OpenVPN server (config.OpenVPN, package ovpnsrv) and the WireGuard
// server (config.WireGuard, package server), which run apart from the
// snakey server; their states are in "gateway", "openvpn" and
// "wireguard".

// ServerView is what GET /v1/server answers.
type ServerView struct {
	Config *config.Server `json:"config"`
	// Revision changes whenever Config does.
	Revision string        `json:"revision"`
	Status   server.Status `json:"status"`
	// Gateway is gateway mode's state.
	Gateway gateway.Status `json:"gateway"`
	// OpenVPN is the OpenVPN server's state.
	OpenVPN ovpnsrv.Status `json:"openvpn"`
	// WireGuard is the WireGuard server's state.
	WireGuard server.WireGuardStatus `json:"wireguard"`
	// Serving: whether the computer is kept awake, and firewall trouble.
	Serving ServingStatus `json:"serving"`
	// FileError: the server's file could not be read. PUT is refused
	// until it is fixed or removed, so the server's keys (which its
	// devices trust) are not replaced by new ones.
	FileError string `json:"file_error,omitempty"`
}

// newServer makes the server (off) and lets the engine name its devices.
func (d *Daemon) newServer() {
	d.srvID = rand.Text()
	d.awake = newAwake(d.lostAwake)
	o := server.Options{Handler: d.eng, Resolver: d.serverResolver, Lookup: d.lookup, Logf: d.logf, Own: d.ownPort}
	if lc, ok := d.sys.(platform.ListenControl); ok {
		o.Control = lc.ListenControl
	}
	d.srv = server.New(o)
	o.Mark = d.sys.Mark()
	d.wgs = server.NewWireGuard(o)
	gopt := gateway.Options{Logf: d.logf}
	if fw, ok := d.sys.(platform.Forwarder); ok {
		d.fwd = platform.NewForwardHub(fw)
		gopt.Forwarder = d.fwd.Part("gateway")
	}
	d.gw = gateway.New(gopt)
	oo := ovpnsrv.Options{Dir: filepath.Join(filepath.Dir(d.path), "openvpn"), RunDir: ovpnRunDir(), DNS: platform.DNS4, Mark: d.sys.Mark(), Logf: d.logf}
	if d.fwd != nil {
		oo.Forward = d.fwd.Part("openvpn").Forward
	}
	d.ovpn = ovpnsrv.New(oo)
	srv, gw, ov, wgs := d.srv, d.gw, d.ovpn, d.wgs
	d.eng.SetDevices(func(a netip.Addr) (string, bool) {
		if name, ok := srv.Device(a); ok {
			return name, true
		}
		if name, ok := ov.Device(a); ok {
			return name, true
		}
		if name, ok := wgs.Device(a); ok {
			return name, true
		}
		return gw.Device(a)
	})
	// Any device's connection leaves as this computer's, which on Linux
	// has a route to the OpenVPN server's clients: refused, as between
	// one server's devices (server.reach). The snakey and WireGuard
	// servers' networks are on no interface; refused all the same, so
	// such a connection does not leave for some other network.
	d.eng.SetClients(d.isClient)
	d.eng.SetOwn(srv.Own)
	// The OpenVPN server's clients are forwarded too: not strangers.
	// Without gateway mode another computer's packets are here only
	// where the system forwards by its own settings: not this computer's
	// programs', so no policy or tunnel of theirs is for it.
	local := func(netip.Addr) bool { return true }
	if l, ok := d.sys.(platform.Locals); ok {
		local = l.Local
	}
	d.eng.SetStrangers(func(a netip.Addr) bool {
		stranger, running := gw.Stranger(a)
		if !running {
			stranger = !local(a)
		}
		return stranger && !ov.Has(a)
	})
}

// ovpnRunDir is where openvpn finds the clients' files once it has
// dropped root: outside the helper's private folder.
func ovpnRunDir() string {
	switch runtime.GOOS {
	case "linux":
		return "/run/snake-openvpn"
	case "darwin":
		// Not /var/run: its group (daemon) may write there.
		return "/var/db/snake-openvpn"
	}
	return ""
}

// applyOpenVPN applies the OpenVPN server's part of c, logging trouble
// (it is in the status too).
func (d *Daemon) applyOpenVPN(c *config.Server) error {
	if d.ovpn == nil {
		return nil
	}
	return d.ovpn.Apply(c.OpenVPN)
}

var loadServer = config.LoadServer // replaced in tests

// startServer loads the server's file and starts the server if it is on.
// A problem is logged and in Status; routing goes on.
func (d *Daemon) startServer() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	go d.startServing() // once this is done; routing need not wait for it
	path := config.ServerPath(d.path)
	c, err := loadServer(path)
	if err != nil {
		d.logf("snakey server: %v", err)
		d.mu.Lock()
		d.srvLoadErr = err.Error()
		d.mu.Unlock()
		return
	}
	if c == nil {
		return
	}
	// A file written by hand may say just "on": the keys are made now
	// and kept, so the invite stays the same from then on.
	changed, err := server.Fill(c)
	if err != nil {
		d.logf("snakey server: %v", err)
	}
	if c.OpenVPN.On {
		ch, err := ovpnsrv.Fill(&c.OpenVPN)
		if err != nil {
			d.logf("%v", err)
		}
		changed = changed || ch
	}
	if c.WireGuard.On {
		ch, err := server.FillWireGuard(&c.WireGuard)
		if err != nil {
			d.logf("%v", err)
		}
		changed = changed || ch
	}
	if g := &c.Gateway; g.On && g.Home == nil {
		// Switched on by hand in the file: home is where it starts.
		if here, err := d.gw.Here(); err == nil {
			g.Home, changed = here, true
		}
	}
	if changed {
		if err := c.Save(path); err != nil {
			d.logf("snakey server: %v", err)
		}
	}
	d.mu.Lock()
	d.srvConf = c
	d.srvRev++
	d.mu.Unlock()
	defer d.changeClientNets(nil, c)()
	if err := d.srv.Apply(c); err != nil {
		d.logf("%v", err)
	}
	if err := d.gw.Apply(c.Gateway); err != nil {
		d.logf("gateway: %v", err)
	}
	if err := d.applyOpenVPN(c); err != nil {
		d.logf("%v", err)
	}
	if err := d.wgs.Apply(c.WireGuard); err != nil {
		d.logf("%v", err)
	}
}

// Server returns the server's configuration without its private keys,
// and its state.
func (d *Daemon) Server() ServerView {
	d.mu.Lock()
	c := d.srvConf
	v := ServerView{FileError: d.srvLoadErr, Serving: d.servingSt, Revision: d.serverRevision()}
	d.mu.Unlock()
	if d.srv != nil {
		v.Status = d.srv.Status()
	}
	if d.gw != nil {
		v.Gateway = d.gw.Status()
	}
	if d.ovpn != nil {
		v.OpenVPN = d.ovpn.Status()
	}
	if d.wgs != nil {
		v.WireGuard = d.wgs.Status()
	}
	if c != nil {
		p := c.Public()
		v.Config = &p
	}
	return v
}

// serverRevision names the configuration as it is now. d.mu is held.
func (d *Daemon) serverRevision() string { return fmt.Sprintf("%s-%d", d.srvID, d.srvRev) }

// SentParts are the parts of the configuration a PUT had. Those it lacks
// (an older app does not know them) stay as they are.
type SentParts struct{ OpenVPN, WireGuard, Krait bool }

var errServerChanged = errors.New("the server's settings changed meanwhile: read them again and redo the change")

// SetServer checks, saves and applies the server's configuration. Keys
// it lacks are kept from the running one (apps get it without them), or
// made when the server is new. The OpenVPN and WireGuard servers' clients
// are not changed here (only by OpenVPNAddClient, WireGuardAddClient and
// so on, so an app's old copy never removes one, which cannot be undone),
// and a part that was not sent (by an app that does not know it) is kept
// whole.
// With a revision, c was made from that one, and is refused with
// errServerChanged if it is no longer the current one.
func (d *Daemon) SetServer(c *config.Server, sent SentParts, revision string) error {
	if c == nil {
		return errors.New("no server configuration")
	}
	off, err := d.replaceServer(c, sent, revision)
	if off {
		d.waits.Stop(pair.Tunnel) // waits for addPaired, which takes srvMu
	}
	return err
}

// replaceServer is SetServer up to where the server is off.
func (d *Daemon) replaceServer(c *config.Server, sent SentParts, revision string) (off bool, err error) {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	old, now := d.srvConf, d.serverRevision()
	d.mu.Unlock()
	if revision != "" && revision != now {
		return false, errServerChanged
	}
	if old == nil {
		old = &config.Server{}
	}
	if !sent.OpenVPN {
		c.OpenVPN = cloneServer(old).OpenVPN
	}
	if !sent.WireGuard {
		c.WireGuard = cloneServer(old).WireGuard
	}
	if !sent.Krait {
		was := cloneServer(old)
		c.Krait, c.KraitMeet, c.KraitSTUN = was.Krait, was.KraitMeet, was.KraitSTUN
	}
	c.WireGuard.Clients = slices.Clone(old.WireGuard.Clients)
	c.WireGuard.LastAddress = old.WireGuard.LastAddress
	c.OpenVPN.Clients = slices.Clone(old.OpenVPN.Clients)
	c.OpenVPN.Revoked = slices.Clone(old.OpenVPN.Revoked)
	err = d.setServerLocked(c)
	// No device can be added to a server that is off, also when another
	// part had trouble after that was saved.
	return !c.On && (err == nil || d.saved(c)), err
}

// setServerLocked is SetServer with d.srvMu held.
func (d *Daemon) setServerLocked(c *config.Server) error {
	d.mu.Lock()
	old, loadErr := d.srvConf, d.srvLoadErr
	d.mu.Unlock()
	if loadErr != "" {
		return errors.New("the server's file could not be read (" + loadErr + "): fix or remove " + config.ServerPath(d.path) + " and restart the helper")
	}
	c.KeepSecrets(old)
	if (c.Cert == "") != (c.Key == "") {
		return errors.New("the server's certificate and key go together: send both or neither")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if _, err := server.Fill(c); err != nil {
		return err
	}
	if c.OpenVPN.On {
		if _, err := ovpnsrv.Fill(&c.OpenVPN); err != nil {
			return err
		}
	}
	if c.WireGuard.On {
		if _, err := server.FillWireGuard(&c.WireGuard); err != nil {
			return err
		}
	}
	if err := server.Check(c); err != nil {
		return err
	}
	if err := d.gatewayHome(c, old); err != nil {
		return err
	}
	if d.srv == nil {
		return errors.New("the helper is not routing")
	}
	if c.On && d.srv.CannotRun() {
		return errors.New("this device cannot run a snakey server")
	}
	if c.WireGuard.On && d.wgs.CannotRun() {
		return errors.New("this device cannot run a WireGuard server")
	}
	if c.Gateway.On && d.gw.CannotRun() {
		return errors.New("this device cannot be a gateway")
	}
	if err := c.Save(config.ServerPath(d.path)); err != nil {
		return err
	}
	d.mu.Lock()
	d.srvConf = c
	d.srvRev++
	d.mu.Unlock()
	defer d.changeClientNets(old, c)()
	// Gateway mode, the VPN servers and the snakey server do not wait on
	// each other: each reports its own trouble in its status.
	gerr := d.gw.Apply(c.Gateway)
	oerr := d.applyOpenVPN(c)
	werr := d.wgs.Apply(c.WireGuard)
	defer d.serving(c)
	if err := d.srv.Apply(c); err != nil {
		return err
	}
	if gerr != nil {
		return gerr
	}
	if oerr != nil {
		return oerr
	}
	return werr
}

// gatewayHome records the home network of gateway mode: the real
// network it is switched on at, where it runs while it is on the real
// network's interface. Apps cannot set it; it stays while gateway mode
// stays on with the same interface.
func (d *Daemon) gatewayHome(c, old *config.Server) error {
	g := &c.Gateway
	g.Home = nil
	if !g.On {
		return nil
	}
	if old != nil && old.Gateway.On && old.Gateway.Interface == g.Interface && old.Gateway.Home != nil {
		g.Home = old.Gateway.Home
		return nil
	}
	if d.gw == nil {
		return errors.New("the helper is not routing")
	}
	here, err := d.gw.Here()
	if err != nil {
		if g.Interface == "" || errors.Is(err, gateway.ErrRouterSilent) && d.gw.OnReal(g.Interface) {
			return fmt.Errorf("gateway: %w", err)
		}
		// Another interface than the real network's, chosen while
		// there is no real network: no home to record.
		return nil
	}
	g.Home = here
	return nil
}

// gatewayStatus is gateway mode's state, nil when it is off.
func (d *Daemon) gatewayStatus() *gateway.Status {
	if d.gw == nil {
		return nil
	}
	st := d.gw.Status()
	if !st.On {
		return nil
	}
	return &st
}

// serverPin is the key of the snakey server set up as c, "" for none.
func serverPin(c *config.Server) string {
	b, _ := pem.Decode([]byte(c.Cert))
	if b == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return ""
	}
	return auth.Pin(cert)
}

// serverStatus is the server's state, nil when none is set up.
func (d *Daemon) serverStatus() *server.Status {
	d.mu.Lock()
	has := d.srvConf != nil
	d.mu.Unlock()
	if !has || d.srv == nil {
		return nil
	}
	st := d.srv.Status()
	// The invite holds the knock key and Boa's path: only GET
	// /v1/server gives it out, not the status every app polls. The same
	// for Krait's room.
	st.Invite, st.KraitRoom = "", ""
	return &st
}

// rebindServer follows a network change: the server looks at this
// computer's addresses again, and gets new sockets where they are bound
// to the network's interface (macOS, Windows).
func (d *Daemon) rebindServer() {
	if d.srv == nil {
		return
	}
	d.gw.NetworkChanged()
	d.srv.NetworkChanged()
	d.wgs.NetworkChanged()
	lc, ok := d.sys.(platform.ListenControl)
	if !ok || !lc.ListenFollowsNetwork() {
		return
	}
	d.waits.NetworkChanged()
	if d.ctl != nil {
		d.ctl.Rebind() // logs trouble and tries again
	}
	if d.sync != nil {
		d.sync.Rebind()
	}
	if err := d.srv.Rebind(); err != nil {
		d.logf("%v", err)
	}
	if err := d.wgs.Rebind(); err != nil {
		d.logf("%v", err)
	}
}

// serverResolver is where the devices' lookups sent to the server's own
// address go: a resolver of the real network, never one on this
// computer (a local stub such as systemd-resolved's 127.0.0.53 would
// ask again as this computer, and a tunnel cannot reach it) nor a
// link-local one. IPv4 first, as the engine picks real resolvers.
func (d *Daemon) serverResolver() (netip.AddrPort, bool) {
	if m, ok := d.sys.(interface {
		RealResolver(netip.AddrPort) netip.AddrPort
	}); ok {
		r := m.RealResolver(netip.AddrPortFrom(platform.DNS4, 53))
		return r, r.Addr() != platform.DNS4 && usableResolver(r.Addr())
	}
	var all []netip.Addr
	if rs, ok := d.sys.(platform.ResolverSource); ok {
		all = rs.Resolvers()
	} else {
		all = platform.ResolvConf("/etc/resolv.conf")
		if !slices.ContainsFunc(all, usableResolver) {
			// systemd-resolved: its stub in /etc/resolv.conf, the
			// real resolvers here.
			all = platform.ResolvConf("/run/systemd/resolve/resolv.conf")
		}
	}
	return pickResolver(all)
}

func usableResolver(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() &&
		a != platform.DNS4 && a != platform.DNS6
}

func pickResolver(all []netip.Addr) (netip.AddrPort, bool) {
	for _, want4 := range []bool{true, false} {
		for _, a := range all {
			if a = a.Unmap(); usableResolver(a) && a.Is4() == want4 {
				return netip.AddrPortFrom(a, 53), true
			}
		}
	}
	return netip.AddrPort{}, false
}

// notShared says which rules are shared with a device (share=) that c does
// not know.
func notShared(shares []decide.Share, c *config.Server) (out []string) {
	for _, s := range shares {
		for _, n := range s.Names {
			if !c.Knows(n) {
				out = append(out, s.Policy+": share="+n+": no Snake Server on this device has a device of this name, so the rule is not shared")
			}
		}
	}
	return out
}
