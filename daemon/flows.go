package daemon

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/irisariuan/snake-core/flows"
	"github.com/irisariuan/snake-core/platform"
)

// On the Mac connections can come into the engine two ways: through the
// virtual interface, or from Apple's network extension inside the app
// (package flows). The person chooses the extension in the app; the
// choice is a file beside the configuration. Chosen, it is used while it
// runs. Otherwise, and when it goes away, the virtual interface is, so
// the policies hold either way.

// CaptureStatus is GET and PUT /v1/capture. A PUT carries Extension only.
type CaptureStatus struct {
	// Extension: Apple's network extension is chosen.
	Extension bool `json:"extension"`
	// Connected: the extension runs and is in touch with the helper.
	Connected bool `json:"connected"`
	// Active: the connections come from it now.
	Active bool `json:"active"`
	// Error says why it is not used though chosen and connected.
	Error string `json:"error,omitempty"`
}

// flowsGrace is how long the extension may be gone (its update replaces
// it) before the virtual interface takes over.
const flowsGrace = 2 * time.Second

// UseFlows lets the extension that f serves be used in place of the
// virtual interface; open makes the system for it. Call it once, before
// f serves.
func (s *Switch) UseFlows(f *flows.Server, open func() (platform.System, error)) {
	s.mu.Lock()
	s.flows, s.openFlows = f, open
	s.mu.Unlock()
	f.Changed = func() {
		if f.Connected() {
			s.followFlows()
		} else {
			time.AfterFunc(s.flowsGrace, s.followFlows)
		}
	}
}

func (s *Switch) flowsFile() string { return filepath.Join(filepath.Dir(s.path), "extension") }

func (s *Switch) flowsChosen() bool {
	_, err := os.Stat(s.flowsFile())
	return err == nil
}

// wantFlows: s.mu is held.
func (s *Switch) wantFlows() bool {
	return s.flows != nil && s.flowsChosen() && s.flows.Connected()
}

// followFlows moves a running session to the way it should use now.
func (s *Switch) followFlows() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.d == nil || s.closed || s.wantFlows() == s.byFlows {
		return
	}
	s.logf("routing moves between the virtual interface and Apple's network extension")
	// The extension's connections wait meanwhile.
	s.flows.Hold()
	s.closeLocked()
	if err := s.startLocked(); err != nil {
		s.flows.Off()
		s.logf("routing: %v", err)
		// As when the virtual interface goes away: the helper ends and
		// is started again.
		select {
		case s.failed <- err:
		default:
		}
	}
}

// openLocked opens the system for the way to use now. s.mu is held.
func (s *Switch) openLocked() (platform.System, error) {
	s.byFlows, s.flowsErr = false, ""
	if s.wantFlows() {
		sys, err := s.openFlows()
		if err == nil {
			s.byFlows = true
			return sys, nil
		}
		s.flowsErr = err.Error()
		s.logf("Apple's network extension is not used: %v", err)
	}
	return s.open()
}

// routeFlows points the extension at the running session, or has it pass
// everything on. s.mu is held.
func (s *Switch) routeFlows() {
	switch {
	case s.flows == nil:
	case s.d != nil && s.byFlows:
		s.flows.Route(s.d.eng)
	default:
		s.flows.Off()
	}
}

func (s *Switch) captureStatus() CaptureStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return CaptureStatus{Extension: s.flowsChosen(), Connected: s.flows.Connected(),
		Active: s.d != nil && s.byFlows, Error: s.flowsErr}
}

// chooseFlows remembers the choice and follows it.
func (s *Switch) chooseFlows(on bool) error {
	var err error
	if on {
		os.MkdirAll(filepath.Dir(s.flowsFile()), 0o755)
		err = os.WriteFile(s.flowsFile(), []byte("connections come from Apple's network extension while it runs\n"), 0o600)
	} else if err = os.Remove(s.flowsFile()); os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return err
	}
	s.followFlows()
	return nil
}

// serveCapture answers /v1/capture; false: another path, or this
// computer has no such extension.
func (s *Switch) serveCapture(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	has := s.flows != nil
	s.mu.Unlock()
	if !has || r.URL.Path != "/v1/capture" {
		return false
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		var q struct{ Extension *bool }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&q); err != nil || q.Extension == nil {
			fail(w, http.StatusBadRequest, `send {"extension": true} or {"extension": false}`)
			return true
		}
		if err := s.chooseFlows(*q.Extension); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return true
		}
	default:
		fail(w, http.StatusMethodNotAllowed, "GET or PUT")
		return true
	}
	writeJSON(w, s.captureStatus())
	return true
}
