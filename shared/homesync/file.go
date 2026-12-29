package homesync

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/policysync"
	"github.com/irisariuan/snake-core/shared/synchome"
)

// kept is what this device remembers, in its file. It has keys.
type kept struct {
	// Home is the home device, with this device's key for it; nil: none.
	Home *control.Computer `json:"home,omitempty"`
	// Off: the person switched it off for now.
	Off bool `json:"off,omitempty"`
	// Key opens what the devices share; nil: this device has none yet.
	Key *policysync.Key `json:"key,omitempty"`
	// State is from the document with this Tag, of this Line (synchome.Info).
	State policysync.State `json:"state"`
	Tag   string           `json:"tag,omitempty"`
	Line  string           `json:"line,omitempty"`
	// Tunnels are the servers of the home device, for the way to it from away.
	Tunnels synchome.Tunnels `json:"tunnels"`
	Last    time.Time        `json:"last,omitzero"`
	Notes   []Note           `json:"notes,omitempty"`
}

// Path is the file of a program whose settings are at path.
func Path(path string) string { return filepath.Join(filepath.Dir(path), "sync.json") }

func load(path string) (kept, error) {
	var k kept
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &k)
	}
	if err != nil {
		return kept{}, fmt.Errorf("the file with what this device knows of the sync could not be read: %w", err)
	}
	return k, nil
}

// save replaces the file, readable by its owner only.
func (k kept) save(path string) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sync-*.tmp") // readable by its owner only
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
