package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension/keep"
)

// Offline serves the local API from the configuration file alone, while
// nothing is routed: on phones the app stops the core when the person
// switches it off, and the policies and tunnels must still be there to
// look at and change.
type Offline struct {
	path string
	asn  asnLists // what a running helper downloaded (asn.go)
	log  *Log
	// ext guards which extensions may run (extensions.go).
	ext *keep.File
	// Devices hears of what is saved (nil: nobody does).
	Devices *DeviceSync
	zone    atomic.Pointer[time.Location] // SetZone
}

// SetZone says in which time zone the device is, as Daemon.SetZone.
func (o *Offline) SetZone(z *time.Location) { o.zone.Store(z) }

// settingsMu orders the changes of the settings while nothing is routed: each
// comes from what the one before saved.
var settingsMu sync.Mutex

// NewOffline checks that the configuration at path can be read. log is
// what it shows as the log.
//
// Rules that do not compile are no reason to refuse it: the person needs
// it to change them.
func NewOffline(path string, log *Log) (_ *Offline, err error) {
	defer caught(log.Logf, "reading the settings", &err)
	if _, err := config.Load(path); err != nil {
		return nil, err
	}
	return &Offline{path: path, asn: asnLists{dir: asnDir(path)}, log: log, ext: &keep.File{}}, nil
}

// HandOver tells that d routes now and is asked in place of o, or nobody does
// any more (nil).
func (o *Offline) HandOver(d *Daemon) {
	if d == nil {
		o.ext.HandOver(false, nil)
		return
	}
	o.ext.HandOver(true, d.ext)
}

// Handler serves the same API as a running Daemon's.
func (o *Offline) Handler() http.Handler { return handler(o) }

// Config returns the saved configuration.
func (o *Offline) Config() *config.Config {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	cfg, err := config.Load(o.path)
	if err != nil {
		return config.Default()
	}
	return cfg
}

// SetConfig validates and saves a configuration.
func (o *Offline) SetConfig(cfg *config.Config) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	s, err := readFollowStore(o.path)
	if err != nil {
		return err
	}
	return o.saveLocked(cfg, s, s.Routers)
}

// settingsAt is the saved settings, named by the file (fileRevision): something else
// may change them too (DeviceSync).
func (o *Offline) settingsAt() (*config.Config, string, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return o.savedLocked()
}

// savedLocked is settingsAt with settingsMu held.
func (o *Offline) savedLocked() (_ *config.Config, _ string, err error) {
	defer caught(o.log.Logf, "reading the settings", &err)
	rev, err := fileRevision(o.path)
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.Load(o.path)
	if err != nil {
		// What is wrong may name what is in them.
		return nil, "", errors.New("the settings of this device cannot be read")
	}
	return cfg, rev, nil
}

// fileRevision names what is in the file at path, which may be missing. With the
// time of the save: apps follow their saves from one revision to the next, so none
// may come back when a change is undone. settingsMu is held.
func fileRevision(path string) (string, error) {
	h := sha256.New()
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		var i fs.FileInfo
		if i, err = f.Stat(); err == nil {
			fmt.Fprintln(h, i.ModTime().UnixNano())
			_, err = io.Copy(h, f)
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ConfigAt is Config and its revision.
func (o *Offline) ConfigAt() (*config.Config, string) {
	cfg, rev, err := o.settingsAt()
	if err != nil {
		return config.Default(), ""
	}
	return cfg, rev
}

// SetConfigAt is SetConfig for settings made from the given revision (see
// Daemon.SetConfigAt).
func (o *Offline) SetConfigAt(cfg *config.Config, revision string) (string, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	_, now, err := o.savedLocked()
	if err != nil {
		return "", err
	}
	if now != revision {
		return "", errConfigChanged
	}
	s, err := readFollowStore(o.path)
	if err != nil {
		return "", err
	}
	if err := o.saveLocked(cfg, s, s.Routers); err != nil {
		return "", err
	}
	_, now, err = o.savedLocked()
	return now, err
}

// Status lists the tunnels, none running.
func (o *Offline) Status() Status {
	cfg := o.Config()
	s := Status{Version: Version, Features: features, System: runtime.GOOS, Mode: cfg.Mode, Tunnels: []TunnelStatus{}, OpenVPN: ovpn.Available,
		Home: HomeStatus{State: HomeOff, Policies: []router.Policy{}}}
	for _, t := range cfg.Tunnels {
		s.Tunnels = append(s.Tunnels, TunnelStatus{ID: t.ID, Name: t.Name, Type: t.Type})
	}
	s.RouterPolicies = readDirectStore(o.path + passesFile).offeredBy(cfg)
	if f, err := readFollowStore(o.path); err == nil {
		s.Follows = f.views(cfg, nil)
	}
	s.Extensions = readExtensions(o.path, cfg, o.log.Logf).Status()
	s.Unsupported = o.unsupported(cfg)
	return s
}

// unsupported is what the rules say this device does not apply. Rules that
// do not compile do not take the status with them: the app needs it to
// show and change them.
func (o *Offline) unsupported(cfg *config.Config) (out []string) {
	var err error
	defer func() {
		if err != nil {
			out = []string{err.Error()}
		}
	}()
	defer caught(o.log.Logf, "reading the rules", &err)
	dec := compile(cfg, o.asn.prefixes)
	return append(dec.Unsupported, notShared(dec.Shares, o.pairServer())...)
}

func (o *Offline) pairServer() *config.Server {
	c, err := loadServer(config.ServerPath(o.path))
	if err != nil || c == nil {
		return &config.Server{}
	}
	return c
}

// CheckHome cannot look at the network while nothing is routed.
func (o *Offline) CheckHome(context.Context) HomeStatus { return o.Status().Home }

// Copies: nothing is asked of a router while nothing is routed.
func (o *Offline) Copies(context.Context) (Copies, error) {
	return Copies{}, errors.New("routing is stopped")
}
func (o *Offline) CopiesWith(ctx context.Context, _ []int) (Copies, error) { return o.Copies(ctx) }
func (o *Offline) Copied(string) (Copies, error)                           { return o.Copies(nil) }

// Pause and Resume: nothing is routed, so there is nothing to pause.
func (o *Offline) Pause(time.Duration) {}
func (o *Offline) Resume()             {}

// RestartTunnel: nothing runs while offline.
func (o *Offline) RestartTunnel(string) error { return ErrNotUsed }

// Records: there are none while nothing is routed.
func (o *Offline) Records() []engine.Record { return []engine.Record{} }

// Test says where a connection would go.
func (o *Offline) Test(app config.App, name string, dst netip.Addr) (v decide.Verdict, _ error) {
	if name == "" && !dst.IsValid() && !app.Known() {
		return decide.Verdict{}, fmt.Errorf("give a name, an address or an app")
	}
	var s *decide.Sessions
	if z := o.zone.Load(); z != nil { // for rules in Hiss that ask for the time
		s = decide.NewSessions()
		s.Now = func() time.Time { return time.Now().In(z) }
	}
	o.withExtensions(func(x *keep.Keeper) {
		v = testFlow(decide.New(o.Config(), o.asn.prefixes), "", s, app, name, dst, false, nil, x.Look())
	})
	return v, nil
}
