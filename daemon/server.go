package daemon

import (
	"errors"
	"net/netip"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/server"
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
// It runs while routing runs: stopped, the helper serves no one.

// ServerView is what GET /v1/server answers.
type ServerView struct {
	Config *config.Server `json:"config"`
	Status server.Status  `json:"status"`
}

// newServer makes the server (off) and lets the engine name its devices.
func (d *Daemon) newServer() {
	o := server.Options{Handler: d.eng, Resolver: d.serverResolver, Logf: d.logf}
	if lc, ok := d.sys.(platform.ListenControl); ok {
		o.Control = lc.ListenControl
	}
	d.srv = server.New(o)
	d.eng.SetDevices(d.srv.Device)
}

// startServer loads the server's file and starts the server if it is on.
// A problem is logged and in Status; routing goes on.
func (d *Daemon) startServer() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	path := config.ServerPath(d.path)
	c, err := config.LoadServer(path)
	if err != nil {
		d.logf("snakey server: %v", err)
		return
	}
	if c == nil {
		return
	}
	// A file written by hand may say just "on": the keys are made now
	// and kept, so the invite stays the same from then on.
	if changed, err := server.Fill(c); err != nil {
		d.logf("snakey server: %v", err)
	} else if changed {
		if err := c.Save(path); err != nil {
			d.logf("snakey server: %v", err)
		}
	}
	d.mu.Lock()
	d.srvConf = c
	d.mu.Unlock()
	if err := d.srv.Apply(c); err != nil {
		d.logf("%v", err)
	}
}

// Server returns the server's configuration without its private keys,
// and its state.
func (d *Daemon) Server() ServerView {
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	v := ServerView{}
	if d.srv != nil {
		v.Status = d.srv.Status()
	}
	if c != nil {
		p := c.Public()
		v.Config = &p
	}
	return v
}

// SetServer checks, saves and applies the server's configuration. Keys
// it lacks are kept from the running one (apps get it without them), or
// made when the server is new.
func (d *Daemon) SetServer(c *config.Server) error {
	if c == nil {
		return errors.New("no server configuration")
	}
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	old := d.srvConf
	d.mu.Unlock()
	c.KeepSecrets(old)
	if err := c.Validate(); err != nil {
		return err
	}
	if _, err := server.Fill(c); err != nil {
		return err
	}
	if err := server.Check(c); err != nil {
		return err
	}
	if d.srv == nil {
		return errors.New("the helper is not routing")
	}
	if c.On && d.srv.CannotRun() {
		return errors.New("this device cannot run a snakey server")
	}
	if err := c.Save(config.ServerPath(d.path)); err != nil {
		return err
	}
	d.mu.Lock()
	d.srvConf = c
	d.mu.Unlock()
	return d.srv.Apply(c)
}

// rebindServer gives the server new sockets after a network change
// where they are bound to the network's interface (macOS, Windows).
func (d *Daemon) rebindServer() {
	lc, ok := d.sys.(platform.ListenControl)
	if !ok || !lc.ListenFollowsNetwork() || d.srv == nil {
		return
	}
	if err := d.srv.Rebind(); err != nil {
		d.logf("%v", err)
	}
}

// serverResolver is where the devices' lookups sent to the server's own
// address go: a resolver of the real network.
func (d *Daemon) serverResolver() (netip.AddrPort, bool) {
	if m, ok := d.sys.(interface {
		RealResolver(netip.AddrPort) netip.AddrPort
	}); ok {
		r := m.RealResolver(netip.AddrPortFrom(platform.DNS4, 53))
		return r, r.Addr() != platform.DNS4
	}
	var all []netip.Addr
	if rs, ok := d.sys.(platform.ResolverSource); ok {
		all = rs.Resolvers()
	} else {
		all = platform.ResolvConf("/etc/resolv.conf")
	}
	for _, a := range all {
		if a = a.Unmap(); a != platform.DNS4 && a != platform.DNS6 {
			return netip.AddrPortFrom(a, 53), true
		}
	}
	return netip.AddrPort{}, false
}
