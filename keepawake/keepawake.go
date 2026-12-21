// Package keepawake keeps the computer from sleeping while it serves
// other devices (the snakey server, gateway mode, the OpenVPN server).
//
// Each system has limits it cannot lift: a Mac still sleeps on battery
// when the lid closes or the battery runs low; Windows ends the request
// when the person chooses Sleep or closes the lid; a Linux system's
// administrators may override the lock. Only idle sleep is stopped.
package keepawake

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Lock keeps the computer awake from Hold until Release.
type Lock struct {
	mu      sync.Mutex
	release func()
}

// Hold keeps the computer awake, saying why. A lock already held is
// kept.
func (l *Lock) Hold(why string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release != nil {
		return nil
	}
	rel, err := hold(why)
	if err != nil {
		return err
	}
	l.release = rel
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

// started waits a moment for a helper program that holds the lock: one
// that ends at once (no permission, no service) did not take it.
func started(cmd interface {
	Start() error
	Wait() error
}, out func() string) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return fmt.Errorf("keep awake: %v: %s", err, strings.TrimSpace(out()))
	case <-time.After(500 * time.Millisecond):
		return nil
	}
}
