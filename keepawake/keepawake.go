// Package keepawake keeps the computer from sleeping while it serves
// other devices (the snakey server, gateway mode, the OpenVPN server).
//
// Each system has limits it cannot lift: a Mac's lock (caffeinate -s)
// holds only on mains power, and a closed lid still sleeps; Windows ends
// the request when the person puts the computer to sleep (power button,
// lid, Start menu), and on Modern Standby on battery 5 minutes after the
// sleep timeout (PowerSetRequest); a Linux system's administrators may
// override the lock (systemd-inhibit), which also refuses other users'
// own request to suspend.
package keepawake

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ErrCannot: this system has nothing that keeps it awake; trying again
// does not help.
var ErrCannot = errors.New("keep awake: this system has nothing for it")

// holdFn is hold (tests replace it).
var holdFn = hold

// Lock keeps the computer awake from Hold until Release. A lock whose
// helper program ends (killed, or refused late) is no longer held, and
// the next Hold takes it again.
type Lock struct {
	// Lost, if set, is called on a goroutine of its own when the lock
	// was lost, not released. Set it before the first Hold.
	Lost func()

	mu      sync.Mutex
	release func()
	gen     uint64
}

// Hold keeps the computer awake, saying why. A lock already held is
// kept.
func (l *Lock) Hold(why string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release != nil {
		return nil
	}
	rel, gone, err := holdFn(why)
	if err != nil {
		return err
	}
	l.gen++
	l.release = rel
	if gone != nil {
		gen := l.gen
		go func() {
			<-gone
			l.mu.Lock()
			lost := l.gen == gen && l.release != nil
			if lost {
				l.release = nil
			}
			l.mu.Unlock()
			if lost && l.Lost != nil {
				l.Lost()
			}
		}()
	}
	return nil
}

// Release lets the computer sleep again.
func (l *Lock) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release != nil {
		l.release()
		l.release = nil
	}
}

// Held reports whether the lock is held.
func (l *Lock) Held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.release != nil
}

// started starts a helper program that holds the lock and waits a
// moment: one that ends at once (no permission, no service) did not
// take it. gone is closed when it ends.
func started(cmd interface {
	Start() error
	Wait() error
}, out func() string) (gone <-chan struct{}, err error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	var werr error
	go func() { werr = cmd.Wait(); close(done) }()
	select {
	case <-done:
		if werr == nil {
			werr = errors.New("ended at once")
		}
		return nil, fmt.Errorf("keep awake: %v: %s", werr, strings.TrimSpace(out()))
	case <-time.After(500 * time.Millisecond):
		return done, nil
	}
}
