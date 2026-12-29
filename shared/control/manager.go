package control

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// ErrNoController: the device to remove is not on the list.
var ErrNoController = errors.New("no such device manages this computer")

// ManagerOptions of a Manager.
type ManagerOptions struct {
	Options
	// Path is the settings' file (Path).
	Path string
	// Name is what devices list this computer as.
	Name func() string
	// Waits is the program's one wait for a device; Pair says where to
	// wait and what to show. Who may connect, and Control, are as for the
	// Server (Options).
	Waits *snakeypair.Waits
	Pair  func() snakeypair.WaitOptions
	// Changed is called after the settings changed (nil: nothing), one
	// change at a time: it must not change them itself.
	Changed func()
	// This is what the person calls it in messages ("": this computer),
	// Restart what to do once the file is mended ("": restart the helper).
	This, Restart string
	// For another list of devices with a server of its own than those that
	// manage this computer: Kind is what they pair for (nil: pair.Control),
	// Port the usual port (0: DefaultPort), and Words what it is called.
	Kind  *pair.Kind
	Port  int
	Words Words
	// Taken says why a port cannot be used (nil: none is in the way).
	Taken func(port int) error
}

// Words are what a Manager says; %s is This.
type Words struct {
	// First asks to switch it on ("let devices manage %s first"), Off says
	// that it went off meanwhile.
	First, Off string
	// Those are the devices ("the devices that may manage %s"), None says
	// that one is not among them.
	Those, None string
}

// noDevice is an ErrNoController in other words.
type noDevice string

func (e noDevice) Error() string        { return string(e) }
func (e noDevice) Is(target error) bool { return target == ErrNoController }

// Manager says who may manage this computer and lets them in: the settings
// in their file, the Server, and pairing by icons.
type Manager struct {
	o   ManagerOptions
	srv *Server

	change sync.Mutex // held while the settings change

	mu   sync.Mutex
	conf *Config
	bad  string // why the file could not be read
}

// View is what the apps show of it.
type View struct {
	On          bool         `json:"on"`
	Port        int          `json:"port"`
	Controllers []Controller `json:"controllers"`
	Status      Status       `json:"status"`
	// FileError: the file could not be read. Changes are refused until
	// it is fixed or removed, so the controllers are not forgotten.
	FileError string `json:"file_error,omitempty"`
}

// NewManager makes one that is off until Start.
func NewManager(o ManagerOptions) *Manager {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Topic == "" {
		o.Topic = "control"
	}
	if o.This == "" {
		o.This = "this computer"
	}
	if o.Restart == "" {
		o.Restart = "restart the helper"
	}
	if o.Kind == nil {
		o.Kind = pair.Control
	}
	if o.Port == DefaultPort {
		o.Port = 0
	}
	if o.Words == (Words{}) {
		o.Words = Words{"let devices manage %s first", "managing %s was switched off", "the devices that may manage %s", ErrNoController.Error()}
	}
	return &Manager{o: o, srv: New(o.Options), conf: &Config{Port: o.Port}}
}

// Start loads the file and listens if it is on. A problem is logged and in
// the View.
func (m *Manager) Start() {
	m.change.Lock()
	defer m.change.Unlock()
	c, err := Load(m.o.Path)
	if err != nil {
		m.o.Logf("%s: %v", m.o.Topic, err)
		m.mu.Lock()
		m.bad = err.Error()
		m.mu.Unlock()
		return
	}
	c.Port = cmp.Or(c.Port, m.o.Port)
	if c.On && (c.Cert == "" || c.Key == "") { // switched on by hand
		if err := c.Fill(m.o.Name()); err != nil {
			m.o.Logf("%s: %v", m.o.Topic, err)
			return
		}
		if err := c.Save(m.o.Path); err != nil {
			m.o.Logf("%s: %v", m.o.Topic, err)
		}
	}
	m.set(c)
}

// set makes c the settings. That it cannot listen now is no error: the
// Server logs it, tries again and says so in its status.
func (m *Manager) set(c *Config) {
	m.mu.Lock()
	m.conf = c
	m.mu.Unlock()
	m.srv.Apply(c)
}

// Close ends every connection. The program closes Waits.
func (m *Manager) Close() { m.srv.Close() }

// Rebind listens anew: the network changed.
func (m *Manager) Rebind() { m.srv.Rebind() }

// Take is Server.Take.
func (m *Manager) Take(c net.Conn) { m.srv.Take(c) }

// Config is the settings as they are now, not to be changed.
func (m *Manager) Config() *Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conf
}

// View returns the settings, without the key, and the state.
func (m *Manager) View() View {
	m.mu.Lock()
	c, bad := m.conf, m.bad
	m.mu.Unlock()
	return View{On: c.On, Port: c.TCPPort(), Controllers: append([]Controller{}, c.Controllers...), Status: m.srv.Status(), FileError: bad}
}

// Set switches it on or off; port 0 is the usual one.
func (m *Manager) Set(on bool, port int) error {
	if port == pair.Port {
		return fmt.Errorf("port %d is where devices pair: choose another", port)
	}
	if port = cmp.Or(port, m.o.Port); port == DefaultPort && m.o.Port == 0 {
		port = 0
	}
	if on && m.o.Taken != nil {
		if err := m.o.Taken(cmp.Or(port, DefaultPort)); err != nil {
			return err
		}
	}
	err := m.update(func(c *Config) error {
		c.On, c.Port = on, port
		return nil
	})
	if !on && err == nil {
		m.o.Waits.Stop(m.o.Kind) // waits for Add, which changes the settings
	}
	return err
}

// Remove lets a device manage this computer no more.
func (m *Manager) Remove(name string) error {
	return m.update(func(c *Config) error {
		n := len(c.Controllers)
		c.Controllers = slices.DeleteFunc(c.Controllers, func(x Controller) bool { return strings.EqualFold(x.Name, name) })
		if len(c.Controllers) == n {
			return noDevice(m.say(m.o.Words.None))
		}
		return nil
	})
}

func (m *Manager) say(words string) string { return strings.ReplaceAll(words, "%s", m.o.This) }

// update changes a copy of the settings, saves it and applies it.
func (m *Manager) update(change func(*Config) error) error {
	m.change.Lock()
	defer m.change.Unlock()
	m.mu.Lock()
	c, bad := m.conf.Clone(), m.bad
	m.mu.Unlock()
	if bad != "" {
		return fmt.Errorf("the file with %s could not be read (%s): fix or remove it and %s", m.say(m.o.Words.Those), bad, m.o.Restart)
	}
	if err := change(c); err != nil {
		return err
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if c.On {
		if err := c.Fill(m.o.Name()); err != nil {
			return err
		}
	}
	if err := c.Save(m.o.Path); err != nil {
		return err
	}
	m.set(c)
	if m.o.Changed != nil {
		m.o.Changed()
	}
	return nil
}

// PairWait starts waiting for a device that may manage this computer; name,
// if set, is the name to list it under; enter says that the app shows the
// icons to enter on the device.
func (m *Manager) PairWait(name string, enter bool) (snakeypair.Status, error) {
	name = strings.TrimSpace(name)
	if name != "" && !snakeypair.GoodName(name) {
		return snakeypair.Status{}, snakeypair.ErrBadName
	}
	on := func() error {
		if !m.Config().On {
			return errors.New(m.say(m.o.Words.First))
		}
		return nil
	}
	o := m.o.Pair()
	o.Kind, o.Enter, o.Allow, o.Control = m.o.Kind, enter, m.o.Allow, m.o.Control
	return m.o.Waits.Start(o, on, func(dev pair.Device, _ string) (string, string, func(), error) {
		return m.Add(dev, name)
	})
}

// PairStatus is the pairing in progress, or the last one.
func (m *Manager) PairStatus(id string) (snakeypair.Status, error) {
	return m.o.Waits.Status(m.o.Kind, id)
}

// PairAnswer passes the person's verdict on an older device's icons.
func (m *Manager) PairAnswer(id string, match bool) (snakeypair.Status, error) {
	return m.o.Waits.Answer(m.o.Kind, id, match)
}

// PairCancel stops waiting.
func (m *Manager) PairCancel(id string) (snakeypair.Status, error) {
	return m.o.Waits.Cancel(m.o.Kind, id)
}

// Add lets a paired device manage this computer. It returns the name it is
// listed under, what the device needs to connect (Ticket) and how to remove
// it again.
func (m *Manager) Add(dev pair.Device, name string) (string, string, func(), error) {
	var tk Ticket
	var before []Controller // the same key's earlier entry
	same := func(x Controller) bool { return auth.PinsEqual(x.Pin, dev.Pin) }
	err := m.update(func(c *Config) error {
		if !c.On {
			return errors.New(m.say(m.o.Words.Off))
		}
		if !auth.ValidPin(dev.Pin) {
			return errors.New("the device sent no valid key")
		}
		// The same key again is the same device.
		if i := slices.IndexFunc(c.Controllers, same); i >= 0 {
			before = []Controller{c.Controllers[i]}
			c.Controllers = slices.Delete(c.Controllers, i, i+1)
		}
		want := name
		if want == "" {
			want = strings.TrimSpace(dev.Name)
		}
		if want == "" || !snakeypair.GoodName(want) {
			want = "device"
		}
		name = want
		for i := 2; c.has(name); i++ {
			name = fmt.Sprintf("%s-%d", want, i)
		}
		c.Controllers = append(c.Controllers, Controller{Name: name, Pin: dev.Pin, Added: time.Now().UTC().Truncate(time.Second)})
		pin, err := c.Pin()
		if err != nil {
			return err
		}
		tk = Ticket{Name: m.o.Name(), Pin: pin, Port: c.TCPPort()}
		return nil
	})
	if err != nil {
		return "", "", nil, err
	}
	undo := func() {
		err := m.update(func(c *Config) error {
			n := len(c.Controllers)
			c.Controllers = slices.DeleteFunc(c.Controllers, same)
			if len(c.Controllers) == n {
				return ErrNoController // removed by the person meanwhile
			}
			// What it had before stays, unless its name went to another.
			for _, b := range before {
				if !c.has(b.Name) {
					c.Controllers = append(c.Controllers, b)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, ErrNoController) {
			m.o.Logf("%s: could not remove %s again: %v", m.o.Topic, name, err)
		}
	}
	return name, tk.String(), undo, nil
}

// has: a controller is called name, ignoring case.
func (c *Config) has(name string) bool {
	return slices.ContainsFunc(c.Controllers, func(x Controller) bool { return strings.EqualFold(x.Name, name) })
}
