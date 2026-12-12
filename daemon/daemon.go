// Package daemon is the background helper: it owns the virtual
// interface, runs the tunnels and the engine, and serves the local API
// the apps' user interfaces talk to.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/wg"
)

// Version is set at build time.
var Version = "dev"

// Daemon is a running core.
type Daemon struct {
	path string
	sys  platform.System
	eng  *engine.Engine
	cap  *capture.Stack
	logf func(string, ...any)

	mu      sync.Mutex
	cfg     *config.Config
	tunnels map[string]*wg.Tunnel
	errs    map[string]string // tunnel id -> why it is not running
}

// Start loads the configuration at path and starts routing through sys.
func Start(path string, sys platform.System, logf func(string, ...any)) (*Daemon, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	d := &Daemon{path: path, sys: sys, logf: logf, eng: engine.New(sys), tunnels: map[string]*wg.Tunnel{}, errs: map[string]string{}}
	d.apply(cfg)
	if d.cap, err = capture.New(sys.Device(), d.eng, capture.Options{}); err != nil {
		d.closeTunnels()
		return nil, err
	}
	return d, nil
}

// Done is closed when the capture stopped.
func (d *Daemon) Done() <-chan struct{} { return d.cap.Done() }

// Close stops everything and removes the routes.
func (d *Daemon) Close() {
	d.sys.Close()
	d.cap.Close()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeTunnels()
}

func (d *Daemon) closeTunnels() {
	for id, t := range d.tunnels {
		t.Close()
		delete(d.tunnels, id)
	}
}

// Config returns the current configuration.
func (d *Daemon) Config() *config.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

// SetConfig validates, saves and applies a configuration.
func (d *Daemon) SetConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(d.path); err != nil {
		return err
	}
	d.apply(cfg)
	return nil
}

// apply restarts the tunnels the configuration uses and swaps the
// policies in. A tunnel that cannot start is reported in Status; its
// policies then fall back or block as their kill switch says.
func (d *Daemon) apply(cfg *config.Config) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeTunnels()
	d.errs = map[string]string{}
	d.cfg = cfg
	running := map[string]engine.Tunnel{}
	if cfg.Mode == config.ModeIsolated {
		for _, id := range used(cfg) {
			t, _ := cfg.Tunnel(id)
			if !t.Enabled {
				d.errs[id] = "switched off"
				continue
			}
			if t.Type != config.TypeWireGuard {
				d.errs[id] = "OpenVPN tunnels are not supported yet"
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			tun, err := wg.Open(ctx, t.Conf, wg.Options{Mark: d.sys.Mark(), Logf: func(f string, a ...any) { d.logf("tunnel "+id+": "+f, a...) }})
			cancel()
			if err != nil {
				d.errs[id] = err.Error()
				d.logf("tunnel %s: %v", id, err)
				continue
			}
			var perr error
			for _, ep := range tun.Endpoints() {
				// A server on this machine is reached without leaving it.
				if ep.IsLoopback() {
					continue
				}
				perr = errors.Join(perr, d.sys.Protect(ep))
			}
			if perr != nil {
				tun.Close()
				d.errs[id] = perr.Error()
				d.logf("tunnel %s: %v", id, perr)
				continue
			}
			d.tunnels[id] = tun
			running[id] = tun
		}
	}
	d.eng.Set(decide.New(cfg, nil), running)
}

// used lists the tunnels enabled policies name, in a stable order.
func used(cfg *config.Config) []string {
	seen := map[string]bool{}
	for _, p := range cfg.Policies {
		if !p.Enabled || (p.Action != "" && p.Action != config.ActionTunnel) {
			continue
		}
		for _, id := range p.Tunnels {
			if _, ok := cfg.Tunnel(id); ok {
				seen[id] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// TunnelStatus is one tunnel's state.
type TunnelStatus struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Running       bool       `json:"running"`
	Error         string     `json:"error,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
}

// Status is the daemon's state.
type Status struct {
	Version     string         `json:"version"`
	Mode        string         `json:"mode"`
	Interface   string         `json:"interface"`
	Tunnels     []TunnelStatus `json:"tunnels"`
	Stats       engine.Stats   `json:"stats"`
	Unsupported []string       `json:"unsupported,omitempty"`
}

// Status reports the tunnels and totals.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{Version: Version, Mode: d.cfg.Mode, Interface: d.sys.Name(), Stats: d.eng.Stats(), Tunnels: []TunnelStatus{}}
	for _, t := range d.cfg.Tunnels {
		ts := TunnelStatus{ID: t.ID, Name: t.Name, Type: t.Type, Error: d.errs[t.ID]}
		if tun, ok := d.tunnels[t.ID]; ok {
			ts.Running = true
			if st, err := tun.Stats(); err == nil {
				ts.Rx, ts.Tx = st.Rx, st.Tx
				if !st.LastHandshake.IsZero() {
					h := st.LastHandshake
					ts.LastHandshake = &h
				}
			}
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	s.Unsupported = decide.New(d.cfg, nil).Unsupported
	return s
}

// Records returns the newest decided connections.
func (d *Daemon) Records() []engine.Record { return d.eng.Records() }

// Test says where a connection would go, without making one.
func (d *Daemon) Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error) {
	if name == "" && !dst.IsValid() && !app.Known() {
		return decide.Verdict{}, fmt.Errorf("give a name, an address or an app")
	}
	d.mu.Lock()
	cfg := d.cfg
	d.mu.Unlock()
	f := decide.Flow{App: app, Dst: dst}
	if name != "" {
		f.Names = []string{name}
	}
	return decide.New(cfg, nil).Decide(f), nil
}
