package extension

import (
	"context"
	"sync"
)

// Room is a number of bytes that many share.
type Room struct {
	mu   sync.Mutex
	left int
	wait []*spot // in their order
}

type spot struct {
	n  int
	ok chan struct{} // closed: it is taken
}

// NewRoom makes a Room of n bytes.
func NewRoom(n int) *Room { return &Room{left: n} }

// Take waits until there is room for n bytes, no longer than ctx.
func (r *Room) Take(ctx context.Context, n int) error {
	r.mu.Lock()
	if len(r.wait) == 0 && r.left >= n {
		r.left -= n
		r.mu.Unlock()
		return nil
	}
	p := &spot{n, make(chan struct{})}
	r.wait = append(r.wait, p)
	r.mu.Unlock()
	select {
	case <-p.ok:
		return nil
	case <-ctx.Done():
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-p.ok: // just now
		r.left += n
	default:
		for i := range r.wait {
			if r.wait[i] == p {
				r.wait = append(r.wait[:i], r.wait[i+1:]...)
				break
			}
		}
	}
	r.next()
	return ctx.Err()
}

// Give gives n bytes back.
func (r *Room) Give(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.left += n
	r.next()
}

func (r *Room) next() {
	for len(r.wait) > 0 && r.wait[0].n <= r.left {
		r.left -= r.wait[0].n
		close(r.wait[0].ok)
		r.wait = r.wait[1:]
	}
}
