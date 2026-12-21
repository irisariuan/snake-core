package snakey

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// The other side of pairing: this computer's own snakey server waits
// for one device (as a router's "Pair a device" and "snakey device
// pair" do). It listens on pair.Port, answers nearby devices' mDNS
// questions, and once a device connects shows the icons; when the
// person confirms here and on the device, the device is added and gets
// the invite.

// PairWait is how long a server waits for a device.
const PairWait = 10 * time.Minute

// Pairing states (Waiting).
const (
	PairWaiting  = "waiting"  // no device yet
	PairIcons    = "icons"    // icons shown, waiting for the person here
	PairOther    = "other"    // confirmed here, waiting for the device
	PairDone     = "done"     // paired
	PairFailed   = "failed"   // stopped; Error says why
	PairCanceled = "canceled" // stopped by the person
)

// PairStatus is what the apps show while the server waits.
type PairStatus struct {
	ID    string     `json:"id"`
	State string     `json:"state"`
	Icons []PairIcon `json:"icons,omitempty"`
	// From is where the device connected from.
	From string `json:"from,omitempty"`
	// Device is the name the device was added under (done).
	Device string `json:"device,omitempty"`
	Error  string `json:"error,omitempty"`
	// Addresses are where devices reach this computer, QR the text of
	// the QR code to show (PairPrefix and the addresses).
	Addresses []string `json:"addresses,omitempty"`
	QR        string   `json:"qr,omitempty"`
	// Nearby says whether devices on the network can list the server.
	Nearby bool `json:"nearby"`
	// Until is when the server stops waiting (Unix ms).
	Until int64 `json:"until,omitempty"`
}

// AddDevice adds a paired device to the server; at is the address the
// device reached this computer at. It returns the name the device was
// added under and the invite to hand it.
type AddDevice func(d pair.Device, at string) (name, invite string, err error)

// Waiting is the server waiting for one device.
type Waiting struct {
	mu     sync.Mutex
	st     PairStatus
	ln     net.Listener
	ann    *pair.Announcer
	answer chan bool
	add    AddDevice
	cancel context.CancelFunc
	done   chan struct{}
}

// WaitOptions say how a server waits for a device.
type WaitOptions struct {
	// Name is what nearby devices list the server as; "" announces
	// nothing (mDNS).
	Name string
	// Listen is the TCP address to wait on ("" : any address, pair.Port).
	Listen string
	// Addrs are the addresses to show (and put into the QR code),
	// without a port.
	Addrs []string
	// Control, when set, keeps the listening socket (and so the
	// answers to devices) outside the capture (platform.ListenControl).
	Control func(network, address string, c syscall.RawConn) error
}

// WaitForDevice starts waiting for one device; add adds it once both
// sides confirmed the icons.
func WaitForDevice(o WaitOptions, add AddDevice) (*Waiting, error) {
	if o.Listen == "" {
		o.Listen = ":" + strconv.Itoa(pair.Port)
	}
	lc := net.ListenConfig{Control: o.Control}
	ln, err := lc.Listen(context.Background(), "tcp", o.Listen)
	if err != nil {
		return nil, fmt.Errorf("cannot wait for a device on %s: %w", o.Listen, err)
	}
	addrs := o.Addrs
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	shown := make([]string, 0, len(addrs))
	for _, a := range addrs {
		shown = append(shown, net.JoinHostPort(a, port))
	}
	ctx, cancel := context.WithTimeout(context.Background(), PairWait)
	id := make([]byte, 8)
	rand.Read(id)
	w := &Waiting{ln: ln, answer: make(chan bool, 1), add: add, cancel: cancel, done: make(chan struct{})}
	w.st = PairStatus{ID: hex.EncodeToString(id), State: PairWaiting, Addresses: shown, Until: time.Now().Add(PairWait).UnixMilli()}
	if len(shown) > 0 {
		w.st.QR = PairPrefix + strings.Join(shown, ",")
	}
	if o.Name != "" {
		if a, err := pair.Announce(o.Name, ln.Addr().(*net.TCPAddr).Port); err == nil {
			w.ann, w.st.Nearby = a, true
		}
	}
	go w.run(ctx)
	return w, nil
}

// Status is the current state.
func (w *Waiting) Status() PairStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := w.st
	st.Icons = append([]PairIcon(nil), w.st.Icons...)
	st.Addresses = append([]string(nil), w.st.Addresses...)
	return st
}

func (w *Waiting) set(f func(s *PairStatus)) {
	w.mu.Lock()
	f(&w.st)
	w.mu.Unlock()
}

func (w *Waiting) fail(state, msg string) {
	w.set(func(s *PairStatus) {
		if s.State != PairDone && s.State != PairCanceled {
			s.State, s.Error = state, msg
		}
	})
}

// Answer passes the person's verdict on the icons.
func (w *Waiting) Answer(match bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.st.State != PairIcons {
		return errors.New("no icons to confirm")
	}
	select {
	case w.answer <- match:
	default:
		return errors.New("already answered")
	}
	if match {
		w.st.State = PairOther
	}
	return nil
}

// Cancel stops waiting.
func (w *Waiting) Cancel() {
	w.set(func(s *PairStatus) {
		if s.State != PairDone && s.State != PairFailed {
			s.State = PairCanceled
		}
	})
	w.cancel()
}

// Active reports whether the server still waits or pairs.
func (w *Waiting) Active() bool {
	switch w.Status().State {
	case PairWaiting, PairIcons, PairOther:
		return true
	}
	return false
}

// Wait returns once the wait has ended (after Cancel, it has stopped
// listening and adds nothing more).
func (w *Waiting) Wait() { <-w.done }

func (w *Waiting) run(ctx context.Context) {
	defer close(w.done)
	defer w.cancel()
	defer w.ln.Close()
	defer func() {
		if w.ann != nil {
			w.ann.Close()
		}
	}()
	go func() { <-ctx.Done(); w.ln.Close() }()
	conn, err := w.ln.Accept()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			w.fail(PairFailed, "no device came within 10 minutes")
		} else {
			w.fail(PairCanceled, "")
		}
		return
	}
	// One device per wait.
	w.ln.Close()
	if w.ann != nil {
		w.ann.Close()
		w.ann = nil
	}
	defer conn.Close()
	go func() { <-ctx.Done(); conn.Close() }()
	conn.SetDeadline(time.Now().Add(pairConfirm))
	s, err := pair.Accept(conn)
	if err != nil {
		w.fail(PairFailed, err.Error())
		return
	}
	icons := make([]PairIcon, 0, len(s.Icons))
	for _, n := range s.Icons {
		icons = append(icons, PairIcon{N: n, Name: pair.IconName(n)})
	}
	w.set(func(st *PairStatus) {
		st.State, st.Icons, st.From = PairIcons, icons, conn.RemoteAddr().String()
	})
	var match bool
	select {
	case match = <-w.answer:
	case <-ctx.Done():
		w.fail(PairCanceled, "")
		return
	}
	if !match {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the server's owner said the icons differ"})
		w.fail(PairFailed, "the icons differ, so someone may be in between: nothing was added")
		return
	}
	m, err := s.Recv()
	if err != nil {
		w.fail(PairFailed, "the device went away before it confirmed")
		return
	}
	if m.Type != pair.Match || m.Device == nil {
		w.fail(PairFailed, "the device said the icons differ: nothing was added")
		return
	}
	if !auth.ValidPin(m.Device.Pin) {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "bad pin"})
		w.fail(PairFailed, "the device sent a bad pin")
		return
	}
	if m.Device.MambaKey != "" {
		if _, err := mamba.ParseKey(m.Device.MambaKey); err != nil {
			m.Device.MambaKey = ""
		}
	}
	at, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	name, invite, err := w.add(*m.Device, at)
	if err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the server could not add the device: " + err.Error()})
		w.fail(PairFailed, "could not add the device: "+err.Error())
		return
	}
	if err := s.Send(pair.Message{Type: pair.Match, Name: name, Invite: invite}); err != nil {
		w.fail(PairFailed, name+" was added, but went away before it got the invite: remove it and pair again")
		return
	}
	w.set(func(st *PairStatus) { st.State, st.Device = PairDone, name })
}
