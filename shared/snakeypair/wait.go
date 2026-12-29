package snakeypair

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
// questions and shows icons; the device on which the person enters them
// is added and gets the invite. A device of an older version shows icons
// to compare instead, which the person here has to choose.

// MaxWait is how long a server waits for a device.
const MaxWait = 10 * time.Minute

// Pairing states (Waiting).
const (
	StateWaiting  = "waiting"  // no device yet
	StateIcons    = "icons"    // icons to compare shown, waiting for the person here
	StateOther    = "other"    // compared here, waiting for the device
	StateDone     = "done"     // paired
	StateFailed   = "failed"   // stopped; Error says why
	StateCanceled = "canceled" // stopped by the person
)

// Status is what the apps show while the server waits.
type Status struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Enter is the icons to enter on the device (WaitOptions.Enter).
	Enter []ColorIcon `json:"enter,omitempty"`
	// Older is a connected device of an older version, while waiting:
	// the person may compare its icons and Answer.
	Older *OlderDevice `json:"older,omitempty"`
	// OlderRefused says that an older device came that this wait cannot
	// take any more: a new one can.
	OlderRefused bool `json:"older_refused,omitempty"`
	// OlderAgain says that an older device came that asks for 7 icons,
	// which nobody shows any more: once the person stops there and
	// connects again, it can compare icons.
	OlderAgain bool `json:"older_again,omitempty"`
	// Icons are the icons to compare (without Enter).
	Icons []Icon `json:"icons,omitempty"`
	// From is where the device connected from.
	From string `json:"from,omitempty"`
	// Device is the name the device was added under (done, or failed
	// when it stayed without its invite: AddDevice).
	Device string `json:"device,omitempty"`
	Error  string `json:"error,omitempty"`
	// Addresses are where devices reach this computer, QR the text of
	// the QR code to show (Prefix and the addresses).
	Addresses []string `json:"addresses,omitempty"`
	QR        string   `json:"qr,omitempty"`
	// Nearby says whether devices on the network can list the server.
	Nearby bool `json:"nearby"`
	// Until is when the server stops waiting (Unix ms).
	Until int64 `json:"until,omitempty"`
}

// OlderDevice is a device that cannot take the icons to enter.
type OlderDevice struct {
	From  string `json:"from"`
	Icons []Icon `json:"icons"`
}

// IconsOf gives icon numbers their names.
func IconsOf(ns pair.Icons) []Icon {
	out := make([]Icon, 0, len(ns))
	for _, n := range ns {
		out = append(out, Icon{N: n, Name: pair.IconName(n)})
	}
	return out
}

func enterIcons(cs pair.Entered) []ColorIcon {
	out := make([]ColorIcon, 0, len(cs))
	for _, c := range cs {
		out = append(out, ColorIcon{N: c.Icon, Color: c.Color, Name: c.String()})
	}
	return out
}

// AddDevice adds a paired device to the server; at is the address the
// device reached this computer at. It returns the name the device was
// added under, the invite to hand it, and undo, which removes it again
// (the device went away before it got the invite); nil keeps the device,
// and the state then names it.
type AddDevice func(d pair.Device, at string) (name, invite string, undo func(), err error)

// finishWait is how long handing over the invite may take.
const finishWait = 30 * time.Second

// Waiting is the server waiting for one device.
type Waiting struct {
	mu     sync.Mutex
	st     Status // while an older device waits, see Status
	adding bool   // the device is being added: Cancel waits for the outcome
	ann    *pair.Announcer
	wait   *pair.Waiter
	add    AddDevice
	self   string
	addr   net.Addr
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

// WaitOptions say how a server waits for a device.
type WaitOptions struct {
	// Name is what nearby devices list the server as; "" announces
	// nothing (mDNS).
	Name string
	// Listener is where devices come from, if it is not the network; closed when
	// the wait ends. Listen, Addrs and Control are not used then.
	Listener net.Listener
	// Listen is the TCP address to wait on ("" : any address, pair.Port).
	Listen string
	// Addrs are the addresses to show (and put into the QR code),
	// without a port.
	Addrs []string
	// Control, when set, keeps the listening socket (and so the
	// answers to devices) outside the capture (platform.ListenControl).
	Control func(network, address string, c syscall.RawConn) error
	// Allow says which addresses devices may connect from (nil: any).
	Allow func(netip.Addr) bool
	// Self is what this side is called in messages to the device
	// ("" : server).
	Self string
	// Enter says that the person sees Status.Enter and can enter the
	// icons on the device. Without it (an app from before that) every
	// device compares icons; for pair.Sync and pair.SyncKey, which are
	// newer, it is always so.
	Enter bool
	// Kind is what the pairing is for (nil: pair.Tunnel).
	Kind *pair.Kind
}

// WaitForDevice starts waiting for one device; add adds it once the
// icons have proven it.
func WaitForDevice(o WaitOptions, add AddDevice) (*Waiting, error) {
	if o.Kind == nil {
		o.Kind = pair.Tunnel
	}
	o.Enter = o.Enter || o.Kind == pair.Sync || o.Kind == pair.SyncKey
	if o.Listen == "" {
		o.Listen = ":" + strconv.Itoa(pair.Port)
	}
	ln := o.Listener
	var shown []string
	if ln == nil {
		lc := net.ListenConfig{Control: o.Control}
		var err error
		if ln, err = lc.Listen(context.Background(), "tcp", o.Listen); err != nil {
			return nil, fmt.Errorf("cannot wait for a device on %s: %w", o.Listen, err)
		}
		port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
		for _, a := range o.Addrs {
			shown = append(shown, net.JoinHostPort(a, port))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), MaxWait)
	id := make([]byte, 8)
	rand.Read(id)
	w := &Waiting{addr: ln.Addr(), add: add, self: cmp.Or(o.Self, "server"), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	w.st = Status{ID: hex.EncodeToString(id), State: StateWaiting, Addresses: shown, Until: time.Now().Add(MaxWait).UnixMilli()}
	if len(shown) > 0 {
		w.st.QR = prefixOf(o.Kind) + strings.Join(shown, ",")
	}
	if o.Name != "" && o.Listener == nil {
		if a, err := o.Kind.Announce(o.Name, ln.Addr().(*net.TCPAddr).Port); err == nil {
			w.ann, w.st.Nearby = a, true
		}
	}
	var code *pair.Code
	if o.Enter {
		code = pair.NewCode()
		w.st.Enter = enterIcons(code.Icons())
	}
	w.wait = o.Kind.Wait(ctx, ln, pair.WaitOptions{Code: code, Allow: o.Allow})
	go w.run()
	return w, nil
}

// Status is the current state.
func (w *Waiting) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := w.st
	if st.State == StateWaiting {
		st.OlderRefused, st.OlderAgain = w.wait.TurnedAway(), w.wait.Again()
		if o := w.wait.Older(); o != nil && len(st.Enter) > 0 {
			st.Older = &OlderDevice{From: o.From.String(), Icons: IconsOf(o.Icons)}
		} else if o != nil {
			st.State, st.From, st.Icons = StateIcons, o.From.String(), IconsOf(o.Icons)
		}
	}
	st.Addresses = append([]string(nil), w.st.Addresses...)
	return st
}

func (w *Waiting) set(f func(s *Status)) {
	w.mu.Lock()
	f(&w.st)
	w.mu.Unlock()
}

// fail ends the wait with state and msg, unless it has already ended.
func (w *Waiting) fail(state, msg string) {
	w.set(func(s *Status) {
		switch s.State {
		case StateDone, StateFailed, StateCanceled:
			return
		}
		s.State, s.Error = state, msg
	})
}

// Answer passes the person's verdict on the icons of an older device.
func (w *Waiting) Answer(match bool) error {
	w.mu.Lock()
	if w.st.State != StateWaiting {
		w.mu.Unlock()
		return errors.New("no icons to confirm")
	}
	o := w.wait.Older()
	w.mu.Unlock()
	// Not under w.mu: a no is sent to the device.
	if err := w.wait.Compare(match); err != nil {
		return err
	}
	w.set(func(s *Status) {
		if match && o != nil && s.State == StateWaiting {
			s.State, s.From, s.Icons = StateOther, o.From.String(), IconsOf(o.Icons)
		}
	})
	return nil
}

// Addr is where it waits.
func (w *Waiting) Addr() net.Addr { return w.addr }

// Cancel stops waiting. A device already being added is added (and the
// state says so).
func (w *Waiting) Cancel() { w.stop(StateCanceled, "") }

// Stop ends the wait as failed, for why.
func (w *Waiting) Stop(why string) { w.stop(StateFailed, why) }

func (w *Waiting) stop(state, msg string) {
	w.mu.Lock()
	adding := w.adding
	if !adding {
		switch w.st.State {
		case StateDone, StateFailed, StateCanceled:
		default:
			w.st.State, w.st.Error = state, msg
		}
	}
	w.mu.Unlock()
	if !adding {
		w.cancel()
	}
}

// Active reports whether the server still waits or pairs.
func (w *Waiting) Active() bool {
	switch w.Status().State {
	case StateWaiting, StateIcons, StateOther:
		return true
	}
	return false
}

// Wait returns once the wait has ended (it listens no more and adds
// nothing more).
func (w *Waiting) Wait() { <-w.done }

func (w *Waiting) run() {
	defer close(w.done)
	defer w.cancel()
	r := <-w.wait.Done()
	if w.ann != nil {
		w.ann.Close()
	}
	switch {
	case errors.Is(r.Err, context.DeadlineExceeded):
		if w.Status().State == StateOther {
			w.fail(StateFailed, "the device did not confirm in time")
			return
		}
		w.fail(StateFailed, "no device was paired within 10 minutes")
		return
	case errors.Is(r.Err, context.Canceled):
		w.fail(StateCanceled, "")
		return
	case errors.Is(r.Err, pair.ErrWrongIcons):
		w.fail(StateFailed, "a device sent wrong icons, by mistake or as a guess: start again for new ones")
		return
	case r.Err != nil:
		w.fail(StateFailed, r.Err.Error())
		return
	}
	w.pair(r.Session, r.Device)
}

// pair adds the device and hands it the invite.
func (w *Waiting) pair(s *pair.Session, d pair.Device) {
	defer s.Close()
	s.SetDeadline(time.Now().Add(finishWait))
	if !auth.ValidPin(d.Pin) {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "bad pin"})
		w.fail(StateFailed, "the device sent a bad pin")
		return
	}
	if d.MambaKey != "" {
		if _, err := mamba.ParseKey(d.MambaKey); err != nil {
			d.MambaKey = ""
		}
	}
	// From here a cancel no longer stops it: the outcome is reported.
	w.mu.Lock()
	switch w.st.State {
	case StateFailed, StateCanceled:
		w.mu.Unlock()
		s.Send(pair.Message{Type: pair.NoMatch})
		return
	}
	w.adding = true
	w.mu.Unlock()
	at, _, _ := net.SplitHostPort(s.LocalAddr().String())
	name, invite, undo, err := w.add(d, at)
	if err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the " + w.self + " could not add the device: " + err.Error()})
		w.finish(StateFailed, "", "could not add the device: "+err.Error())
		return
	}
	s.SetDeadline(time.Now().Add(finishWait)) // adding may have taken a while
	if err := s.Send(pair.Message{Type: pair.Match, Name: name, Invite: invite}); err != nil {
		if undo == nil {
			w.finish(StateFailed, name, name+" was added, but went away before it got the invite: give it the invite by hand, or remove it and pair again")
			return
		}
		undo()
		w.finish(StateFailed, "", "the device went away before it got the invite: nothing was added")
		return
	}
	w.finish(StateDone, name, "")
}

func (w *Waiting) finish(state, device, msg string) {
	w.mu.Lock()
	w.adding = false
	w.st.State, w.st.Device, w.st.Error = state, device, msg
	w.mu.Unlock()
}
