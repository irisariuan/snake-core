package homesync

import (
	"crypto/sha256"
	"encoding/hex"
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
	// Keys open what the devices share, the newest first. The older ones stay:
	// the home device may put back a copy from before.
	Keys policysync.Keys `json:"keys,omitempty"`
	// Used is the id of the one that opened or sealed what is there; "": none
	// did yet.
	Used string `json:"used,omitempty"`
	// State is from the document with this Tag, of this Line (synchome.Info).
	State policysync.State `json:"state"`
	Tag   string           `json:"tag,omitempty"`
	Line  string           `json:"line,omitempty"`
	// Sent is what holds if the last document arrived without an answer. Where
	// another device wrote since, this one cannot tell: then what it changed
	// meanwhile meets its own document as another device's.
	Sent *sent `json:"sent,omitempty"`
	// OwnSwitches and OwnDNS: see choices.go.
	OwnSwitches bool `json:"own_switches,omitempty"`
	OwnDNS      bool `json:"own_dns,omitempty"`
	// Said is what goes with the next round.
	Said policysync.Choices `json:"said,omitzero"`
	// Tunnel is the same about tunnels (tunnels.go), and Paused what was known of
	// them when they were switched off here: they go on from there.
	Tunnel tunnelChoices          `json:"tunnel,omitzero"`
	Paused *policysync.VaultState `json:"paused,omitempty"`
	// Link and Due are of a link (link.go), in the place of State.
	Link *policysync.LinkState `json:"link,omitempty"`
	Due  *due                  `json:"due,omitempty"`
	// Writer is the name of a link in the documents' histories (Link.Device).
	Writer string `json:"writer,omitempty"`
	// Alone: iCloud's document had no history the last time (linked).
	Alone bool `json:"alone,omitempty"`
	// Tunnels are the servers of the home device, for the way to it from away.
	Tunnels synchome.Tunnels `json:"tunnels"`
	Last    time.Time        `json:"last,omitzero"`
	Notes   []Note           `json:"notes,omitempty"`
}

type sent struct {
	Sum   string           `json:"sum"` // of the document as it was sealed
	State policysync.State `json:"state"`
	// Removed is the vault (Doc.VaultID) that it took out, by the choice that is
	// still in kept.Tunnel; "": none.
	Removed string `json:"removed,omitempty"`
	// Link is that of a link, in the place of State.
	Link *policysync.LinkState `json:"link,omitempty"`
}

func sumOf(doc []byte) string {
	s := sha256.Sum256(doc)
	return hex.EncodeToString(s[:])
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

// save replaces the file. On Windows the folder says who can read it.
func (k kept) save(path string) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return synchome.WriteFile(path, b)
}
