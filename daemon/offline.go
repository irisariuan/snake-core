package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/router"
)

// Offline serves the local API from the configuration file alone, while
// nothing is routed: on phones the app stops the core when the person
// switches it off, and the policies and tunnels must still be there to
// look at and change.
type Offline struct {
	path string
	mu   sync.Mutex
	asn  asnLists // what a running helper downloaded (asn.go)
	log  *Log
}

// NewOffline checks that the configuration at path can be read. log is
// what it shows as the log.
func NewOffline(path string, log *Log) (*Offline, error) {
	if _, err := config.Load(path); err != nil {
		return nil, err
	}
	return &Offline{path: path, asn: asnLists{dir: asnDir(path)}, log: log}, nil
}

// Handler serves the same API as a running Daemon's.
func (o *Offline) Handler() http.Handler { return handler(o) }

// Config returns the saved configuration.
func (o *Offline) Config() *config.Config {
	o.mu.Lock()
	defer o.mu.Unlock()
	cfg, err := config.Load(o.path)
	if err != nil {
		return config.Default()
	}
	return cfg
}

// SetConfig validates and saves a configuration.
func (o *Offline) SetConfig(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return cfg.Save(o.path)
}

// Status lists the tunnels, none running.
func (o *Offline) Status() Status {
	cfg := o.Config()
	s := Status{Version: Version, Features: features, Mode: cfg.Mode, Tunnels: []TunnelStatus{}, OpenVPN: ovpn.Available,
		Home: HomeStatus{State: HomeOff, Policies: []router.Policy{}}}
	for _, t := range cfg.Tunnels {
		s.Tunnels = append(s.Tunnels, TunnelStatus{ID: t.ID, Name: t.Name, Type: t.Type})
	}
	s.RouterPolicies = readDirectStore(o.path + passesFile).offeredBy(cfg)
	s.Unsupported = decide.New(cfg, o.asn.prefixes).Unsupported
	return s
}

// CheckHome cannot look at the network while nothing is routed.
func (o *Offline) CheckHome(context.Context) HomeStatus { return o.Status().Home }

// Copies: nothing is asked of a router while nothing is routed.
func (o *Offline) Copies(context.Context) (Copies, error) {
	return Copies{}, errors.New("routing is stopped")
}

// Pause and Resume: nothing is routed, so there is nothing to pause.
func (o *Offline) Pause(time.Duration) {}
func (o *Offline) Resume()             {}

// RestartTunnel: nothing runs while offline.
func (o *Offline) RestartTunnel(string) error { return ErrNotUsed }

// Records: there are none while nothing is routed.
func (o *Offline) Records() []engine.Record { return []engine.Record{} }

// Test says where a connection would go.
func (o *Offline) Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error) {
	if name == "" && !dst.IsValid() && !app.Known() {
		return decide.Verdict{}, fmt.Errorf("give a name, an address or an app")
	}
	return testFlow(o.Config(), o.asn.prefixes, "", nil, app, name, dst, false, nil), nil
}
