package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/decide"
)

// What rules with ttl=-1 decided lasts until a rule ends it, so it is
// kept beside the configuration, as a router does (sessions.json).

// sessionsWait gathers changes that come together into one write.
const sessionsWait = 2 * time.Second

type sessionsFile struct {
	path string
	s    *decide.Sessions
	logf func(string, ...any)

	writing sync.Mutex // held while the file is written; before mu

	mu     sync.Mutex
	timer  *time.Timer // set: a write is due
	closed bool
}

// keepSessions loads the sessions kept for the configuration at
// configPath into s and writes them again when they change.
func keepSessions(configPath string, s *decide.Sessions, logf func(string, ...any)) *sessionsFile {
	f := &sessionsFile{path: filepath.Join(filepath.Dir(configPath), "sessions.json"), s: s, logf: logf}
	b, err := os.ReadFile(f.path)
	if err == nil {
		var list []decide.SavedSession
		if err = json.Unmarshal(b, &list); err == nil {
			s.Load(list)
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		logf("sessions: %v", err)
	}
	s.OnChange = f.changed
	return f
}

func (f *sessionsFile) changed() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer == nil && !f.closed {
		f.timer = time.AfterFunc(sessionsWait, f.write)
	}
}

func (f *sessionsFile) write() {
	f.writing.Lock()
	defer f.writing.Unlock()
	f.mu.Lock()
	due := f.timer != nil
	f.timer = nil
	f.mu.Unlock()
	// Not under mu: a connection may wait for it (changed).
	if !due {
		return // written meanwhile
	}
	if err := f.save(); err != nil {
		f.logf("sessions: %v", err)
	}
}

// close writes what is still due.
func (f *sessionsFile) close() {
	f.mu.Lock()
	if f.timer != nil {
		f.timer.Stop()
	}
	f.closed = true
	f.mu.Unlock()
	f.write() // also waits for one that runs
}

// save replaces the file, readable by its owner only.
func (f *sessionsFile) save() error {
	b, err := json.Marshal(f.s.Permanent())
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".sessions-*.json") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}
