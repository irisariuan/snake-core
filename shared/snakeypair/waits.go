package snakeypair

import (
	"errors"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

var (
	// ErrNoPairing: nothing waits (any more) for what was asked.
	ErrNoPairing = errors.New("no pairing in progress: start again")
	// ErrBadName: see GoodName.
	ErrBadName = errors.New("a device name is one line of up to 40 letters, without control characters")
)

// Waits is a program's wait for a device to pair: one at a time, whatever
// it is for, as they share the port. The zero value is ready.
type Waits struct {
	mu     sync.Mutex
	w      *Waiting
	kind   *pair.Kind // what w pairs for
	closed error      // no new wait: why
}

// Start waits for a device (WaitForDevice); a wait already running is
// stopped. on says whether what the pairing is for is on. It is
// asked again once it waits, as it may be switched off meanwhile: whoever
// does that saves it before calling Stop.
func (s *Waits) Start(o WaitOptions, on func() error, add AddDevice) (Status, error) {
	if o.Kind == nil {
		o.Kind = pair.Tunnel
	}
	if err := on(); err != nil {
		return Status{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w != nil {
		s.w.Cancel()
		s.w.Wait()
	}
	if s.closed != nil {
		return Status{}, s.closed
	}
	w, err := WaitForDevice(o, add)
	if err != nil {
		return Status{}, err
	}
	s.w, s.kind = w, o.Kind
	if err := on(); err != nil {
		w.Cancel()
		w.Wait()
		return Status{}, err
	}
	return w.Status(), nil
}

// Stop ends a wait of that kind (what it is for is off) and returns when no
// device is being added any more.
func (s *Waits) Stop(kind *pair.Kind) {
	s.mu.Lock()
	w := s.w
	if s.kind != kind {
		w = nil
	}
	s.mu.Unlock()
	w.end()
}

// Close is Stop for any kind, for good: Start returns err from then on.
func (s *Waits) Close(err error) {
	s.mu.Lock()
	w := s.w
	s.closed = err
	s.mu.Unlock()
	w.end()
}

func (w *Waiting) end() {
	if w != nil {
		w.Cancel()
		w.Wait()
	}
}

// NetworkChanged ends a wait whose socket is bound to the old network's
// interface (macOS, Windows).
func (s *Waits) NetworkChanged() {
	s.mu.Lock()
	w := s.w
	s.mu.Unlock()
	if w != nil {
		w.Stop("the network changed: start again")
	}
}

// of is the pairing of that kind (and id, unless ""), nil if there is none:
// who pairs for one thing never sees or answers the pairing for another.
func (s *Waits) of(kind *pair.Kind, id string) *Waiting {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil || s.kind != kind || (id != "" && s.w.Status().ID != id) {
		return nil
	}
	return s.w
}

// Status is the pairing of that kind in progress, or the last one.
func (s *Waits) Status(kind *pair.Kind, id string) (Status, error) {
	w := s.of(kind, id)
	if w == nil {
		return Status{}, ErrNoPairing
	}
	return w.Status(), nil
}

// Answer passes the person's verdict on an older device's icons.
func (s *Waits) Answer(kind *pair.Kind, id string, match bool) (Status, error) {
	w := s.of(kind, id)
	if w == nil {
		return Status{}, ErrNoPairing
	}
	err := w.Answer(match)
	return w.Status(), err
}

// Cancel stops waiting.
func (s *Waits) Cancel(kind *pair.Kind, id string) (Status, error) {
	w := s.of(kind, id)
	if w == nil {
		return Status{}, ErrNoPairing
	}
	w.Cancel()
	return w.Status(), nil
}

// GoodName: a device name is one line of up to 40 characters, valid UTF-8,
// without control or formatting characters (bidi overrides among them), and
// not "." or "..", which a request's path cannot name.
func GoodName(n string) bool {
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > 40 || n == "." || n == ".." {
		return false
	}
	return !strings.ContainsFunc(n, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}
