package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// Computer is a computer this device may manage. Each has a key of its
// own, so two computers cannot tell that the same device manages both.
type Computer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Addr is where it is: host:port.
	Addr string `json:"addr"`
	// Pin is the computer's key pin, Cert and Key this device's key
	// for it (PEM).
	Pin   string    `json:"pin,omitempty"`
	Cert  string    `json:"cert,omitempty"`
	Key   string    `json:"key,omitempty"`
	Added time.Time `json:"added"`
	Known
}

// Known is what a computer said about itself in its state, kept so that
// apps show it as one device also while it cannot be reached. It is only
// for showing: a computer may say what it likes.
type Known struct {
	// System is its operating system, as Go names it ("darwin"); Router:
	// it is a router.
	System string `json:"system,omitempty"`
	Router bool   `json:"router,omitempty"`
	// RouterKey is the key by which a router is saved for exits, ServerPin
	// that of its snakey server, which a tunnel to it has as server_pin.
	RouterKey string `json:"router_key,omitempty"`
	ServerPin string `json:"server_pin,omitempty"`
}

// ReadKnown reads it from the answer to GET /v1/status. What is not valid
// is left out.
func ReadKnown(status []byte) (Known, error) {
	var k Known
	if err := json.Unmarshal(status, &k); err != nil {
		return Known{}, err
	}
	if len(k.System) > 20 || strings.ContainsFunc(k.System, func(r rune) bool { return r < 'a' || r > 'z' }) {
		k.System = ""
	}
	// By its length too: line breaks between the letters count as nothing.
	if key, err := base64.StdEncoding.DecodeString(k.RouterKey); err != nil || len(key) != ed25519.PublicKeySize || len(k.RouterKey) != base64.StdEncoding.EncodedLen(len(key)) {
		k.RouterKey = ""
	}
	if !auth.ValidPin(k.ServerPin) || len(k.ServerPin) != len(auth.PinPrefix)+base64.RawStdEncoding.EncodedLen(sha256.Size) {
		k.ServerPin = ""
	}
	return k, nil
}

// learnEvery is how often one computer can have the file written.
const learnEvery = time.Minute

var (
	learnedMu sync.Mutex
	learnedAt = map[string]time.Time{} // by the computer's id
)

// Learn keeps what the computer c said, if that is new.
func Learn(path string, c Computer, k Known) error {
	if c.Known == k {
		return nil
	}
	learnedMu.Lock()
	soon := time.Since(learnedAt[c.ID]) < learnEvery
	if !soon {
		learnedAt[c.ID] = time.Now()
	}
	learnedMu.Unlock()
	if soon { // a later state has it too
		return nil
	}
	return changeComputers(path, func(all []Computer) ([]Computer, error) {
		// Not by the id alone: it may be paired again meanwhile.
		i := slices.IndexFunc(all, func(x Computer) bool { return x.ID == c.ID && x.Pin == c.Pin })
		if i < 0 {
			return nil, ErrNoComputer
		}
		all[i].Known = k
		return all, nil
	})
}

// Public is the computer without the keys, for apps.
func (c Computer) Public() Computer {
	c.Pin, c.Cert, c.Key = "", "", ""
	return c
}

// TLS is how to connect to it: it must have the pinned key.
func (c Computer) TLS() (*tls.Config, error) {
	id, err := tls.X509KeyPair([]byte(c.Cert), []byte(c.Key))
	if err != nil {
		return nil, errors.New("this device's key for the computer is not valid: pair again")
	}
	return auth.ClientTLS(id, c.Pin, "", ALPN)
}

// NewComputer is the computer that answered a pairing at host with t.
func NewComputer(t Ticket, host, cert, key string) Computer {
	id := make([]byte, 8)
	rand.Read(id)
	name := strings.TrimSpace(t.Name)
	if name == "" {
		name = host
	}
	return Computer{ID: hex.EncodeToString(id), Name: name, Addr: net.JoinHostPort(host, strconv.Itoa(t.Port)), Pin: t.Pin, Cert: cert, Key: key,
		Added: time.Now().UTC().Truncate(time.Second)}
}

// ErrNoComputer: none has that id.
var ErrNoComputer = errors.New("no such computer")

// ComputersPath is the file beside the configuration at path.
func ComputersPath(path string) string { return filepath.Join(filepath.Dir(path), "computers.json") }

// computersMu orders the file's changes, and keeps readers away
// meanwhile (Windows does not replace a file that is open): on phones the running core and
// the stopped one both serve it.
var computersMu sync.RWMutex

type computersFile struct {
	Computers []Computer `json:"computers"`
}

// Computers reads the file; a missing one has none.
func Computers(path string) ([]Computer, error) {
	computersMu.RLock()
	defer computersMu.RUnlock()
	return readComputers(path)
}

func readComputers(path string) ([]Computer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f computersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f.Computers, nil
}

// FindComputer is the computer with this id.
func FindComputer(path, id string) (Computer, error) {
	all, err := Computers(path)
	if err != nil {
		return Computer{}, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return Computer{}, ErrNoComputer
}

func changeComputers(path string, change func([]Computer) ([]Computer, error)) error {
	computersMu.Lock()
	defer computersMu.Unlock()
	all, err := readComputers(path)
	if err != nil {
		return err
	}
	if all, err = change(all); err != nil {
		return err
	}
	b, err := json.MarshalIndent(computersFile{all}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

// AddComputer keeps a newly paired computer. One known by the same key
// already is replaced and keeps its id.
func AddComputer(path string, c Computer) (Computer, error) {
	err := changeComputers(path, func(all []Computer) ([]Computer, error) {
		for i := range all {
			if auth.PinsEqual(all[i].Pin, c.Pin) {
				c.ID, c.Known = all[i].ID, all[i].Known
				all[i] = c
				return all, nil
			}
		}
		return append(all, c), nil
	})
	return c, err
}

// ChangeComputer sets the name and the address, each if not empty; an
// address without a port keeps the port.
func ChangeComputer(path, id, name, addr string) (Computer, error) {
	name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
	var out Computer
	err := changeComputers(path, func(all []Computer) ([]Computer, error) {
		i := slices.IndexFunc(all, func(c Computer) bool { return c.ID == id })
		if i < 0 {
			return nil, ErrNoComputer
		}
		if name != "" {
			all[i].Name = name
		}
		if addr != "" {
			_, port, _ := net.SplitHostPort(all[i].Addr)
			a, err := address(addr, port)
			if err != nil {
				return nil, err
			}
			all[i].Addr = a
		}
		out = all[i]
		return all, nil
	})
	return out, err
}

// address is s as host:port; port is used if s has none.
func address(s, port string) (string, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		host, p = strings.Trim(s, "[]"), port
	}
	n, err := strconv.Atoi(p)
	name, _, zone := strings.Cut(host, "%")
	if ip, e := netip.ParseAddr(name); zone && (e != nil || !ip.Is6()) {
		name = "" // only an IPv6 address has a zone
	}
	if name == "" || strings.ContainsAny(host, "/@?#\\ \t\r\n[]") || err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q is not a name or an address", s)
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

// RemoveComputer forgets a computer, with this device's key for it.
func RemoveComputer(path, id string) error {
	return changeComputers(path, func(all []Computer) ([]Computer, error) {
		n := len(all)
		all = slices.DeleteFunc(all, func(c Computer) bool { return c.ID == id })
		if len(all) == n {
			return nil, ErrNoComputer
		}
		return all, nil
	})
}
