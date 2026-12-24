// Package control lets other devices on the local network manage this
// computer as its own apps do. Each is paired once by matching icons and
// from then on known by its key (mutual TLS 1.3, both keys pinned).
package control

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// DefaultPort is the TCP port controllers connect to.
const DefaultPort = 7446

// Config is what is set up, in a file of its own: nothing a controller
// may change.
type Config struct {
	On bool `json:"on"`
	// Port is the TCP port; 0: DefaultPort.
	Port int `json:"port,omitempty"`
	// Cert and Key are this computer's identity (PEM), which the
	// controllers pin.
	Cert        string       `json:"cert,omitempty"`
	Key         string       `json:"key,omitempty"`
	Controllers []Controller `json:"controllers,omitempty"`
}

// Controller is a device that may manage this computer.
type Controller struct {
	Name string `json:"name"`
	// Pin is its key's (package auth).
	Pin   string    `json:"pin"`
	Added time.Time `json:"added"`
}

// Path is the file beside the configuration at path.
func Path(path string) string { return filepath.Join(filepath.Dir(path), "control.json") }

// TCPPort is the port in use.
func (c *Config) TCPPort() int {
	if c.Port == 0 {
		return DefaultPort
	}
	return c.Port
}

// Clone is a copy that shares nothing with c.
func (c *Config) Clone() *Config {
	n := *c
	n.Controllers = slices.Clone(c.Controllers)
	return &n
}

// Validate checks c.
func (c *Config) Validate() error {
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("control: port %d", c.Port)
	}
	names, pins := map[string]bool{}, map[string]bool{}
	for _, x := range c.Controllers {
		n := strings.ToLower(x.Name)
		if strings.TrimSpace(n) == "" || names[n] {
			return fmt.Errorf("control: device %q has no name of its own", x.Name)
		}
		if !auth.ValidPin(x.Pin) || pins[x.Pin] {
			return fmt.Errorf("control: device %q has no key of its own", x.Name)
		}
		names[n], pins[x.Pin] = true, true
	}
	return nil
}

// Fill makes this computer's identity if c lacks it; name labels it.
func (c *Config) Fill(name string) error {
	if c.Cert != "" && c.Key != "" {
		return nil
	}
	cert, key, _, err := auth.GenerateIdentity(name)
	if err != nil {
		return err
	}
	c.Cert, c.Key = string(cert), string(key)
	return nil
}

// Pin is what controllers pin this computer's identity by.
func (c *Config) Pin() (string, error) {
	id, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
	if err != nil {
		return "", errors.New("control: this computer's key is not valid")
	}
	return auth.IdentityPin(id)
}

// Ticket is what a paired controller needs to connect, besides the
// address it paired at.
type Ticket struct {
	// Name is the computer's.
	Name string `json:"name"`
	Pin  string `json:"pin"`
	Port int    `json:"port"`
}

func (t Ticket) String() string {
	b, _ := json.Marshal(t)
	return string(b)
}

// ParseTicket reads what String wrote.
func ParseTicket(s string) (Ticket, error) {
	var t Ticket
	if err := json.Unmarshal([]byte(s), &t); err != nil || !auth.ValidPin(t.Pin) || t.Port < 1 || t.Port > 65535 {
		return Ticket{}, errors.New("control: the computer's answer is not valid")
	}
	return t, nil
}

// Load reads the file; a missing one is an empty Config.
func Load(path string) (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save writes the file, readable by its owner only (it holds a key).
func (c *Config) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

// writeFile replaces the file at path, readable by its owner only. After a
// power cut it is the old one or the new one, never an empty one: without its
// key every device would have to be paired again.
func writeFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".control-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The new name too, where a folder can be synced (not on Windows).
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
