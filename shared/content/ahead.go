package content

import (
	"context"
	"io"
	"sync"
	"time"
)

// peekWait is how long the start of a body of no known length is waited for:
// it may go on until it is answered.
const peekWait = time.Second

// ahead reads a body in the background, so that waiting for it can be given
// up without losing any of it.
type ahead struct {
	rc   io.ReadCloser
	ch   chan piece
	done chan struct{}
	once sync.Once
	left []byte
	err  error
}

type piece struct {
	b   []byte
	err error
}

// It ends with ctx: whoever answers in the site's place may not close the body.
func readAhead(ctx context.Context, rc io.ReadCloser) *ahead {
	a := &ahead{rc: rc, ch: make(chan piece), done: make(chan struct{})}
	go func() {
		// Closed here and not by Close: that may wait for a Read.
		defer func() { _ = rc.Close() }()
		for {
			b := make([]byte, 16<<10)
			n, err := rc.Read(b)
			select {
			case a.ch <- piece{b[:n], err}:
			case <-a.done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	context.AfterFunc(ctx, func() { _ = a.Close() })
	return a
}

// peek returns up to about most bytes of the start, what came within wait.
func (a *ahead) peek(most int, wait time.Duration) ([]byte, error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for len(a.left) < most && a.err == nil {
		select {
		case p := <-a.ch:
			a.left, a.err = append(a.left, p.b...), p.err
		case <-t.C:
			return a.left, nil
		case <-a.done:
			return a.left, io.ErrClosedPipe
		}
	}
	return a.left, a.err
}

func (a *ahead) Read(p []byte) (int, error) {
	for len(a.left) == 0 {
		if a.err != nil {
			return 0, a.err
		}
		select {
		case c := <-a.ch:
			a.left, a.err = c.b, c.err
		case <-a.done:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(p, a.left)
	a.left = a.left[n:]
	return n, nil
}

func (a *ahead) Close() error {
	a.once.Do(func() { close(a.done) })
	return nil
}
