package engine

import (
	"io"
	"net"
	"sync"
	"time"
)

// Connections blocked in drop mode "pretend" (config.Policy.DropMode), as
// in the router's drop sink: opened, whatever the program sends is thrown
// away, and nothing ever comes back. The program waits for its own timeout
// instead of learning at once that it is blocked.

const (
	// heldMax is how many are held at once; beyond it the oldest is closed.
	heldMax = 128
	// heldFor is how long each is held at most.
	heldFor = 10 * time.Minute
)

// held are the connections held now. The zero value is ready.
type held struct {
	mu   sync.Mutex
	list []net.Conn // oldest first
}

// hold keeps c until the program closes it, and closes it at the latest
// after heldFor.
func (h *held) hold(c net.Conn) {
	h.mu.Lock()
	h.list = append(h.list, c)
	var oldest net.Conn
	if len(h.list) > heldMax {
		oldest = h.list[0]
		h.list = append(h.list[:0], h.list[1:]...)
	}
	h.mu.Unlock()
	if oldest != nil {
		oldest.Close()
	}
	c.SetReadDeadline(time.Now().Add(heldFor))
	io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{c}, make([]byte, 512))
	c.Close()
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, x := range h.list {
		if x == c {
			h.list = append(h.list[:i], h.list[i+1:]...)
			break
		}
	}
}

// closeAll lets go of them: what blocked them may do so no longer, and
// their programs are to try again.
func (h *held) closeAll() {
	h.mu.Lock()
	list := h.list
	h.list = nil
	h.mu.Unlock()
	for _, c := range list {
		c.Close()
	}
}
