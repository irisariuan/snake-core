package snakey

import (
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
// added under, the invite to hand it, and undo, which removes it again
// (the device went away before it got the invite).
type AddDevice func(d pair.Device, at string) (name, invite string, undo func(), err error)

// pairHandshake is how long a connection may take to show icons; until
// then a failed connection reveals nothing, and the server goes on
// waiting for another.
const pairHandshake = 10 * time.Second

// Waiting is the server waiting for one device.
type Waiting struct {
	mu     sync.Mutex
	st     PairStatus
	adding bool // the device is being added: Cancel waits for the outcome
	ln     net.Listener
	ann    *pair.Announcer
	allow  func(netip.Addr) bool
	kind   *pair.Kind
	answer chan bool
	add    AddDevice
	ctx    context.Context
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
	// Allow says which addresses devices may connect from (nil: any).
	Allow func(netip.Addr) bool
	// Kind is what the pairing is for (nil: pair.Tunnel).
	Kind *pair.Kind
}

// WaitForDevice starts waiting for one device; add adds it once both
// sides confirmed the icons.
func WaitForDevice(o WaitOptions, add AddDevice) (*Waiting, error) {
	if o.Kind == nil {
		o.Kind = pair.Tunnel
	}
	if o.Listen == "" {
		o.Listen = ":" + strconv.Itoa(pair.Port)
	}
	lc := net.ListenConfig{Control: o.Control}
	ln, err := lc.Listen(context.Background(), "tcp", o.Listen)
	if err != nil {
		return nil, fmt.Errorf("cannot wait for a device on %s: %w", o.Listen, err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	shown := make([]string, 0, len(o.Addrs))
	for _, a := range o.Addrs {
		shown = append(shown, net.JoinHostPort(a, port))
	}
	ctx, cancel := context.WithTimeout(context.Background(), PairWait)
	id := make([]byte, 8)
	rand.Read(id)
	w := &Waiting{ln: ln, allow: o.Allow, kind: o.Kind, answer: make(chan bool, 1), add: add, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	w.st = PairStatus{ID: hex.EncodeToString(id), State: PairWaiting, Addresses: shown, Until: time.Now().Add(PairWait).UnixMilli()}
	if len(shown) > 0 {
		w.st.QR = prefixOf(o.Kind) + strings.Join(shown, ",")
	}
	if o.Name != "" {
		if a, err := o.Kind.Announce(o.Name, ln.Addr().(*net.TCPAddr).Port); err == nil {
			w.ann, w.st.Nearby = a, true
		}
	}
	go w.run()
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

// fail ends the wait with state and msg, unless it has already ended.
func (w *Waiting) fail(state, msg string) {
	w.set(func(s *PairStatus) {
		switch s.State {
		case PairDone, PairFailed, PairCanceled:
			return
		}
		s.State, s.Error = state, msg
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

// Cancel stops waiting. A device already being added is added (and the
// state says so).
func (w *Waiting) Cancel() { w.stop(PairCanceled, "") }

// Stop ends the wait as failed, for why.
func (w *Waiting) Stop(why string) { w.stop(PairFailed, why) }

func (w *Waiting) stop(state, msg string) {
	w.mu.Lock()
	adding := w.adding
	if !adding {
		switch w.st.State {
		case PairDone, PairFailed, PairCanceled:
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
	case PairWaiting, PairIcons, PairOther:
		return true
	}
	return false
}

// Wait returns once the wait has ended (it listens no more and adds
// nothing more).
func (w *Waiting) Wait() { <-w.done }

// won is a connection that got as far as icons.
type won struct {
	conn net.Conn
	s    *pair.Session
}

// pairHandshakes is how many connections may run the key agreement at
// once (pairPerAddr from one address), so stray connections cannot
// hold up a device.
const (
	pairHandshakes = 8
	pairPerAddr    = 2
)

func (w *Waiting) run() {
	defer close(w.done)
	defer w.cancel()
	defer func() {
		if w.ann != nil {
			w.ann.Close()
		}
	}()
	stopLn := context.AfterFunc(w.ctx, func() { w.ln.Close() })
	defer stopLn()
	defer w.ln.Close()

	// Each connection runs the key agreement on its own; the first to
	// get as far as icons is the one, and the others are dropped.
	hctx, stopAll := context.WithCancel(w.ctx)
	var (
		mu     sync.Mutex
		busy   int
		perIP  = map[netip.Addr]int{}
		first  = make(chan won, 1)
		wg     sync.WaitGroup
		accErr = make(chan error, 1)
	)
	go func() {
		retries := 0
		for {
			conn, err := w.ln.Accept()
			if err != nil {
				// A passing error (out of file descriptors, a connection
				// aborted) is waited out, as net/http does.
				// A lasting one ends the wait, saying why.
				if w.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && retries < 50 {
					retries++
					select {
					case <-time.After(100 * time.Millisecond):
						continue
					case <-w.ctx.Done():
					}
				}
				accErr <- err
				return
			}
			retries = 0
			ra, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
			ip := ra.Addr().Unmap()
			if w.allow != nil && !w.allow(ip) {
				conn.Close()
				continue
			}
			mu.Lock()
			if busy >= pairHandshakes || perIP[ip] >= pairPerAddr {
				mu.Unlock()
				conn.Close()
				continue
			}
			busy++
			perIP[ip]++
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				s := handshake(hctx, w.kind, conn)
				mu.Lock()
				busy--
				if perIP[ip]--; perIP[ip] == 0 {
					delete(perIP, ip)
				}
				mu.Unlock()
				if s == nil {
					return
				}
				select {
				case first <- won{conn, s}:
				default:
					conn.Close() // another got there first
				}
			}()
		}
	}()
	var got won
	select {
	case got = <-first:
	case err := <-accErr:
		switch {
		case w.ctx.Err() != nil:
			w.fail(w.ended())
		default:
			w.fail(PairFailed, "cannot wait for a device: "+err.Error())
		}
		stopAll()
		wg.Wait()
		dropLate(first)
		return
	}
	// One device per wait: no one else gets a second guess.
	w.ln.Close()
	<-accErr
	if w.ann != nil {
		w.ann.Close()
		w.ann = nil
	}
	stopAll()
	wg.Wait()
	// Another may have reached icons before stopAll: it is dropped.
	dropLate(first)
	w.pair(got.conn, got.s)
}

// dropLate closes a connection that reached icons after the wait was
// decided (all handshakes have returned).
func dropLate(first chan won) {
	select {
	case o := <-first:
		o.conn.Close()
	default:
	}
}

// ended is the state and message for a wait whose context ended.
func (w *Waiting) ended() (string, string) {
	if errors.Is(w.ctx.Err(), context.DeadlineExceeded) {
		if w.Status().State == PairWaiting {
			return PairFailed, "no device came within 10 minutes"
		}
		if w.Status().State == PairOther {
			return PairFailed, "the device did not confirm in time"
		}
		return PairFailed, "nobody confirmed the icons in time"
	}
	return PairCanceled, ""
}

// handshake runs the key agreement with one connection; nil: it did
// not get as far as icons.
func handshake(ctx context.Context, kind *pair.Kind, conn net.Conn) *pair.Session {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(pairHandshake))
	s, err := kind.Accept(conn)
	if err != nil || ctx.Err() != nil {
		conn.Close()
		return nil
	}
	return s
}

type recvd struct {
	m   pair.Message
	err error
}

func (w *Waiting) pair(conn net.Conn, s *pair.Session) {
	defer conn.Close()
	stopConn := context.AfterFunc(w.ctx, func() { conn.Close() })
	defer stopConn()
	// The person here and the device both have until this to answer.
	until := time.Now().Add(pairConfirm)
	if d, ok := w.ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	conn.SetDeadline(until)
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	icons := make([]PairIcon, 0, len(s.Icons))
	for _, n := range s.Icons {
		icons = append(icons, PairIcon{N: n, Name: pair.IconName(n)})
	}
	// The device may answer first, a no included: it is read at once.
	from := make(chan recvd, 1)
	go func() { m, err := s.Recv(); from <- recvd{m, err} }()
	w.set(func(st *PairStatus) {
		if st.State == PairWaiting {
			st.State, st.Icons, st.From = PairIcons, icons, conn.RemoteAddr().String()
		}
	})
	var dev *recvd
	gone := func(r recvd) bool {
		switch {
		case r.err != nil && w.ctx.Err() != nil:
			w.fail(w.ended())
		case r.err != nil:
			w.fail(PairFailed, "the device went away before it confirmed")
		case r.m.Type != pair.Match || r.m.Device == nil:
			w.fail(PairFailed, "the device said the icons differ: nothing was added")
		default:
			return false
		}
		return true
	}
	select {
	case match := <-w.answer:
		if !match {
			s.Send(pair.Message{Type: pair.NoMatch, Error: "the server's owner said the icons differ"})
			w.fail(PairFailed, "the icons differ, so someone may be in between: nothing was added")
			return
		}
	case r := <-from:
		if gone(r) {
			return
		}
		dev = &r
		// The device said yes: the person here still has to.
		select {
		case match := <-w.answer:
			if !match {
				s.Send(pair.Message{Type: pair.NoMatch, Error: "the server's owner said the icons differ"})
				w.fail(PairFailed, "the icons differ, so someone may be in between: nothing was added")
				return
			}
		case <-timer.C:
			w.fail(PairFailed, "nobody confirmed the icons in time")
			return
		case <-w.ctx.Done():
			// The device has said yes: only the person here can be late.
			if errors.Is(w.ctx.Err(), context.DeadlineExceeded) {
				w.fail(PairFailed, "the time ran out before the device was added")
			} else {
				w.fail(PairCanceled, "")
			}
			return
		}
	case <-timer.C:
		w.fail(PairFailed, "nobody confirmed the icons in time")
		return
	case <-w.ctx.Done():
		w.fail(w.ended())
		return
	}
	if dev == nil {
		select {
		case r := <-from:
			if gone(r) {
				return
			}
			dev = &r
		case <-timer.C:
			w.fail(PairFailed, "the device did not confirm in time")
			return
		case <-w.ctx.Done():
			w.fail(w.ended())
			return
		}
	}
	d := *dev.m.Device
	if !auth.ValidPin(d.Pin) {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "bad pin"})
		w.fail(PairFailed, "the device sent a bad pin")
		return
	}
	if d.MambaKey != "" {
		if _, err := mamba.ParseKey(d.MambaKey); err != nil {
			d.MambaKey = ""
		}
	}
	// From here a cancel no longer stops it: the outcome is reported.
	w.mu.Lock()
	if w.ctx.Err() != nil || w.st.State != PairOther {
		w.mu.Unlock()
		if errors.Is(w.ctx.Err(), context.DeadlineExceeded) {
			w.fail(PairFailed, "the time ran out before the device was added")
		} else {
			w.fail(PairCanceled, "")
		}
		return
	}
	w.adding = true
	w.mu.Unlock()
	stopConn()
	at, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	name, invite, undo, err := w.add(d, at)
	if err != nil {
		s.Send(pair.Message{Type: pair.NoMatch, Error: "the server could not add the device: " + err.Error()})
		w.finish(PairFailed, "", "could not add the device: "+err.Error())
		return
	}
	if err := s.Send(pair.Message{Type: pair.Match, Name: name, Invite: invite}); err != nil {
		undo()
		w.finish(PairFailed, "", "the device went away before it got the invite: nothing was added")
		return
	}
	w.finish(PairDone, name, "")
}

func (w *Waiting) finish(state, device, msg string) {
	w.mu.Lock()
	w.adding = false
	w.st.State, w.st.Device, w.st.Error = state, device, msg
	w.mu.Unlock()
}
