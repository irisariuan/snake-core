package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/flows"
	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension/keep"
)

// Switch turns routing on and off while the helper itself keeps running,
// so the app can stop and start routing without asking for an
// administrator password each time (the helper is a system service that
// the system starts again whenever it ends).
//
// Stopped, the helper has no virtual interface, no routes and no
// tunnels: the Mac's traffic goes out as if the helper were not there.
// The choice is kept in a file beside the configuration, so a stopped
// helper stays stopped after a restart of the Mac until the app starts
// it again.
//
// API, in addition to Daemon.Handler's while routing:
//
//	POST /v1/start   start routing -> status
//	POST /v1/stop    stop routing -> status
//	POST /v1/restart end the helper so its service manager starts it again -> {"restarting": true}
//
// While stopped, GET /v1/status answers with "stopped": true, and
// GET/PUT /v1/config read and save the file, GET /v1/logs,
// /v1/dns/lists, /v1/computers, /v1/remote and what DeviceSync answers work as
// ever; the rest answers 503.
type Switch struct {
	path string // configuration file
	open func() (platform.System, error)
	log  *Log
	// ext guards which extensions may run while there is no daemon. It is
	// held after mu, never before.
	ext  keep.File
	logf func(string, ...any) // log.Logf

	mu      sync.Mutex
	d       *Daemon
	handler http.Handler
	cancel  context.CancelFunc // the running daemon's watchers
	failed  chan error
	restart chan struct{}
	// devices goes on while nothing is routed (nil: not on this system).
	devices *DeviceSync
	flows   *flows.Server // see UseFlows; nil without one
	problem string        // why the helper is stopped without having been asked to
}

// NewSwitch starts routing unless it was stopped before.
func NewSwitch(path string, open func() (platform.System, error), logf func(string, ...any)) (*Switch, error) {
	log := NewLog(logf)
	logf = log.Logf
	s := &Switch{path: path, open: open, log: log, logf: logf, failed: make(chan error, 1), restart: make(chan struct{}, 1)}
	if SyncsDevices() {
		s.devices = NewDeviceSync(path, log)
		s.devices.Start()
	}
	// Whatever an earlier helper that did not stop cleanly left behind.
	platform.Cleanup()
	clearBodies(path)
	if _, err := os.Stat(s.stopFile()); err == nil {
		logf("routing is stopped (started again by the app)")
		if err := setInbound(ServingRules, nil); err != nil {
			logf("%v", err)
		}
		return s, nil
	}
	if err := s.Start(); !errors.Is(err, ErrMistake) {
		if err != nil {
			s.devices.Close()
		}
		return s, err
	}
	// Ending would have the system start the helper again, over and over,
	// and nobody could change the settings that it fails with (a rule).
	logf("routing is stopped: it could not start with these settings")
	if err := setInbound(ServingRules, nil); err != nil {
		logf("%v", err)
	}
	wait := switchRetry
	go func() {
		for ; ; wait = min(2*wait, 5*time.Minute) {
			time.Sleep(wait)
			if !s.startAgain() {
				return
			}
		}
	}()
	return s, nil
}

// switchRetry is the first wait before a start that failed is tried again.
var switchRetry = 5 * time.Second

// startAgain tries a start that failed once more: it may have been a mistake
// of that moment. false: no other try is needed.
func (s *Switch) startAgain() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.problem == "" {
		return false // started or stopped since, or the helper ends
	}
	// First without the interface, which would come and go.
	if _, err := load(s.path, (&asnLists{dir: asnDir(s.path)}).prefixes, func(string, ...any) {}); err != nil {
		return true
	}
	return s.startLocked() != nil
}

func (s *Switch) stopFile() string { return filepath.Join(filepath.Dir(s.path), "stopped") }

// Failed reports a routing session that ended by itself (the virtual
// interface went away).
func (s *Switch) Failed() <-chan error { return s.failed }

// Restarts reports a request to restart the helper (POST /v1/restart).
// The helper then ends with RestartExitCode, and the service manager
// starts it again: launchd for a KeepAlive job, Windows for a service
// whose recovery action is a restart (see snaked install).
func (s *Switch) Restarts() <-chan struct{} { return s.restart }

// RestartExitCode is what the helper ends with when asked to restart:
// not 0, so Windows counts it as a failure and runs the recovery action.
const RestartExitCode = 3

// Running reports whether routing is on.
func (s *Switch) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d != nil
}

// Woke tells a running session that the system is awake again (for
// systems that say so themselves). Stopped, it does nothing.
func (s *Switch) Woke(asleep time.Duration) {
	s.mu.Lock()
	d := s.d
	s.mu.Unlock()
	if d != nil {
		d.Woke(asleep)
	}
}

// UseFlows gives the connections that f takes (Apple's network extension
// on the Mac) to the running session, beside those of its virtual
// interface. Call it once.
func (s *Switch) UseFlows(f *flows.Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows = f
	if s.d != nil {
		f.Route(s.d.eng)
	}
}

// Start starts routing. Starting a running one does nothing.
func (s *Switch) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startLocked()
}

func (s *Switch) startLocked() (err error) {
	if s.d != nil {
		return nil
	}
	defer func() {
		switch {
		case err == nil:
			s.problem = ""
		case s.problem != "" || errors.Is(err, ErrMistake): // startAgain goes on after any error
			s.problem = "routing could not start: " + err.Error()
		}
	}()
	began := time.Now()
	sys, err := s.open()
	if err != nil {
		return err
	}
	opened := time.Since(began)
	d, err := s.startOn(sys)
	if err != nil {
		sys.Close()
		if dev := sys.Device(); dev != nil {
			dev.Close()
		}
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go WatchSleep(ctx, 2*time.Second, 10*time.Second, d.Woke)
	go d.WatchHome(ctx)
	go d.WatchClock(ctx)
	go d.WatchASN(ctx)
	go d.WatchHealth(ctx)
	go d.WatchNetwork(ctx, 3*time.Second)
	go func() {
		select {
		case <-ctx.Done():
		case <-d.Done():
			select {
			case s.failed <- errors.New("the virtual interface stopped"):
			default:
			}
		}
	}()
	s.d, s.handler, s.cancel = d, d.Handler(), cancel
	s.ext.HandOver(true, d.ext)
	if s.flows != nil {
		s.flows.Route(d.eng)
	}
	os.Remove(s.stopFile())
	s.logf("routing started through %s in %v (interface and routes %v); tunnels connect in the background",
		sys.Name(), time.Since(began).Round(time.Millisecond), opened.Round(time.Millisecond))
	return nil
}

// startOn is StartLog with a panic as its error, so that the interface and
// the routes do not stay.
func (s *Switch) startOn(sys platform.System) (_ *Daemon, err error) {
	defer caught(s.logf, "starting", &err)
	return s.devices.Starting(func() (*Daemon, error) { return StartLog(s.path, sys, s.log) })
}

// Stop stops routing and remembers that, until Start.
func (s *Switch) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	os.MkdirAll(filepath.Dir(s.stopFile()), 0o755)
	if err := os.WriteFile(s.stopFile(), []byte("routing stopped by the app\n"), 0o600); err != nil {
		s.logf("remembering the stop: %v", err)
	}
	s.problem = ""
	s.closeLocked()
	return nil
}

// Close stops routing without remembering it (the helper is ending).
func (s *Switch) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problem = ""
	s.closeLocked()
	s.devices.Close()
}

func (s *Switch) closeLocked() {
	if s.d == nil {
		return
	}
	s.cancel()
	if s.flows != nil {
		s.flows.Route(nil)
	}
	s.d.Close()
	s.devices.Ended(s.d)
	s.d, s.handler, s.cancel = nil, nil, nil
	s.ext.HandOver(false, nil)
	s.logf("routing stopped")
}

// stoppedStatus is the status of a helper that is not routing.
func (s *Switch) stoppedStatus() Status {
	mode := config.ModeIsolated
	var offered map[string][]string
	var ext []ExtensionStatus
	if cfg, err := config.Load(s.path); err == nil {
		mode = cfg.Mode
		offered = readDirectStore(s.path + passesFile).offeredBy(cfg)
		ext = readExtensions(s.path, cfg, s.logf).Status()
	}
	return Status{Version: Version, Features: features, Build: Build(), System: runtime.GOOS, Mode: mode, Stopped: true, Tunnels: []TunnelStatus{},
		OpenVPN: ovpn.Available, Snakey: true, Home: HomeStatus{State: HomeOff, Policies: []router.Policy{}}, RouterPolicies: offered, Extensions: ext}
}

func (s *Switch) status() Status {
	s.mu.Lock()
	d := s.d
	s.mu.Unlock()
	if d != nil {
		return d.Status()
	}
	st := s.stoppedStatus()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.problem != "" {
		st.Unsupported = []string{s.problem}
	}
	return st
}

// saveStopped saves cfg, which an app sent as body, while nothing is routed. It
// returns the answer's code for an error. rev, if there is one, is what the change
// was made from, synced that a sync made it; made is what the save made of it, while there is one.
func (s *Switch) saveStopped(body []byte, cfg *config.Config, rev string, synced bool) (made string, code int, _ error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	if rev != "" {
		_, now, err := s.devices.off.savedLocked()
		if err != nil {
			return "", http.StatusInternalServerError, err
		}
		if now != rev {
			return "", http.StatusConflict, errConfigChanged
		}
	}
	was, err := config.Load(s.path)
	if err == nil {
		keepMITM(body, was, cfg, false)
		keepExtensions(body, was, cfg)
		cfg.KeepExits(was)
		cfg.KeepOnlyHere(was)
	} else {
		was = config.Default()
	}
	if !synced {
		holdMITM(body, was, cfg)
		if err := decide.RefuseSave(cfg, was); err != nil {
			return "", http.StatusBadRequest, err
		}
	}
	if err := check(cfg, s.path, nil, s.logf); err != nil {
		return "", refusedCode(err), err
	}
	if err := cfg.Save(s.path); err != nil {
		return "", http.StatusInternalServerError, err
	}
	if s.devices.Paired() {
		_, made, _ = s.devices.off.savedLocked() // none: the app reads them again
	}
	return made, 0, nil
}

// Handler serves the API: the daemon's while routing, a small one while not.
func (s *Switch) Handler() http.Handler {
	return s.devices.Over(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/start":
			if err := s.Start(); err != nil {
				fail(w, http.StatusInternalServerError, "routing could not start: "+err.Error())
				return
			}
			writeJSON(w, s.status())
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/stop":
			s.Stop()
			writeJSON(w, s.status())
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/restart":
			// The answer goes out first: the helper shuts its API down
			// gracefully, so this request completes before it ends.
			writeJSON(w, map[string]bool{"restarting": true})
			select {
			case s.restart <- struct{}{}:
			default: // already asked
			}
			return
		}
		s.mu.Lock()
		h := s.handler
		s.mu.Unlock()
		if h != nil {
			h.ServeHTTP(w, r)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/logs":
			s.log.serve(w, r)
		case strings.HasPrefix(r.URL.Path, "/v1/computers"), strings.HasPrefix(r.URL.Path, "/v1/remote/"):
			mux := http.NewServeMux()
			computerRoutes(mux, control.ComputersPath(s.path), nil)
			mux.ServeHTTP(w, r)
		case r.URL.Path == "/v1/extensions", strings.HasPrefix(r.URL.Path, "/v1/extensions/"):
			o, err := NewOffline(s.path, s.log)
			if err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			o.ext, o.Devices = &s.ext, s.devices // o is new for each call
			o.Handler().ServeHTTP(w, r)
		case r.URL.Path == "/v1/dns/lists":
			mux := http.NewServeMux()
			dnsListRoutes(mux)
			mux.ServeHTTP(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			writeJSON(w, s.status())
		case r.Method == http.MethodGet && r.URL.Path == "/v1/config":
			cfg, err := config.Load(s.path)
			if err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			if s.devices.Paired() { // it may change them too
				cfg, rev := s.devices.off.ConfigAt()
				writeJSON(w, struct {
					*config.Config
					Revision string `json:"revision"`
				}{cfg, rev})
				return
			}
			writeJSON(w, cfg)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/config":
			rev := r.URL.Query().Get("revision")
			if r.URL.Query().Has("revision") && !s.devices.Paired() { // there is none while stopped
				fail(w, http.StatusConflict, errConfigChanged.Error())
				return
			}
			body, ok := readConfig(w, r)
			if !ok {
				return
			}
			cfg := config.Default()
			if err := json.Unmarshal(body, cfg); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			made, code, err := s.saveStopped(body, cfg, rev, r.URL.Query().Get("synced") != "")
			if err != nil {
				fail(w, code, err.Error())
				return
			}
			s.devices.Changed()
			writeJSON(w, struct {
				Status
				Revision string `json:"revision,omitempty"`
			}{s.status(), made})
			go s.startAgain() // if it failed with the settings before
		default:
			fail(w, http.StatusServiceUnavailable, "routing is stopped; start it first (POST /v1/start)")
		}
	}))
}
