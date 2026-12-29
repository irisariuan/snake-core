package synchome

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// The hand-over of the key: a device that has it shows icons, and the person
// enters them on one that lacks it (pair.SyncKey). The home device joins the two,
// which may be in different networks. It only passes on what they say: without
// the icons it can neither read the key nor put another one in its place, and a
// guess at them ends the pairing.

// upgrade is the protocol that the connection goes over to.
const upgrade = "snake-sync-key"

const (
	// giveWait is how long a device with the key may wait and pair: a little
	// longer than snakeypair.MaxWait.
	giveWait = 11 * time.Minute
	// mostSaid is the most that one device can say to the other: a pairing is
	// far shorter, and this is no way to send anything else.
	mostSaid = 64 << 10
	// mostJoined is how many may pair at once.
	mostJoined = 4
)

// Shorter in tests.
var (
	// takerSpeaks is how long the device that takes the key may say nothing at
	// first: it holds the place of others meanwhile.
	takerSpeaks = 10 * time.Second
	// checkEvery is how soon two devices are parted when one of them may not
	// sync here any more.
	checkEvery = 5 * time.Second
)

var (
	// ErrNobody: no device waits to hand over the key.
	ErrNobody = errors.New("no device is waiting to hand over its key: start it there first")
	// ErrBusy: another device already waits, or too many pair.
	ErrBusy = errors.New("another device is handing over its key: finish or stop that first")
)

// handover has the one device that waits.
type handover struct {
	// known: the device may still sync here.
	known  func(Device) bool
	mu     sync.Mutex
	wait   *giving
	joined int
}

type giving struct {
	by      Device
	stop    context.CancelFunc
	claimed bool // handover.mu
	// taker gets the other device once someone claimed this: nil if it is gone
	// again.
	taker chan *taker
}

type taker struct {
	net.Conn
	by Device
}

// look forgets who waits if it may not sync here any more. h.mu is held.
func (h *handover) look() {
	if h.wait != nil && !h.known(h.wait.by) {
		h.wait.stop()
		h.wait = nil
	}
}

// from is who waits, "" if it is nobody or the device that asks.
func (h *handover) from(by Device) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.look()
	if h.wait == nil || h.wait.by.Pin == by.Pin {
		return ""
	}
	return h.wait.by.Name
}

// offer makes g the one that waits, also in place of an earlier connection of
// the same device.
func (h *handover) offer(g *giving) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.look()
	if h.wait != nil {
		if h.wait.by.Pin != g.by.Pin {
			return ErrBusy
		}
		h.wait.stop()
	}
	h.wait = g
	return nil
}

// withdraw takes g back; false: someone claimed it.
func (h *handover) withdraw(g *giving) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if g.claimed {
		return false
	}
	if h.wait == g {
		h.wait = nil
	}
	return true
}

// claim takes the one that waits, for by. The caller sends to its taker.
func (h *handover) claim(by Device) (*giving, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.look()
	switch {
	case h.wait == nil || h.wait.by.Pin == by.Pin:
		return nil, ErrNobody
	case h.joined >= mostJoined:
		return nil, ErrBusy
	}
	g := h.wait
	h.wait, g.claimed = nil, true
	h.joined++
	return g, nil
}

func (h *handover) done() {
	h.mu.Lock()
	h.joined--
	h.mu.Unlock()
}

// give keeps a device's connection until another one takes it, then joins the
// two.
func (h *handover) give(w http.ResponseWriter, r *http.Request, by Device, refuse func(http.ResponseWriter, error)) {
	ctx, stop := context.WithTimeout(r.Context(), giveWait)
	defer stop()
	g := &giving{by: by, stop: stop, taker: make(chan *taker, 1)}
	if err := h.offer(g); err != nil {
		refuse(w, err)
		return
	}
	conn := goOver(w, giveWait)
	// It has nothing to say before the other device does: what comes sooner is
	// its end.
	first := make(chan []byte, 1)
	if conn != nil {
		defer conn.Close()
		go func() {
			b := make([]byte, 4<<10)
			n, _ := conn.Read(b)
			first <- b[:n]
		}()
		select {
		case t := <-g.taker:
			defer h.done()
			if t != nil {
				h.join(ctx, &taker{conn, by}, t, first)
			}
			return
		case <-first:
		case <-ctx.Done():
		}
	}
	if !h.withdraw(g) {
		if t := <-g.taker; t != nil {
			t.Close()
		}
		h.done()
	}
}

// take joins a device to the one that waits.
func (h *handover) take(w http.ResponseWriter, by Device, refuse func(http.ResponseWriter, error)) {
	g, err := h.claim(by)
	if err != nil {
		refuse(w, err)
		return
	}
	conn := goOver(w, giveWait)
	if conn == nil {
		g.taker <- nil
		return
	}
	g.taker <- &taker{conn, by}
}

// goOver takes the connection from the server and tells the device; nil: it is
// gone.
func goOver(w http.ResponseWriter, most time.Duration) net.Conn {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil
	}
	conn.SetDeadline(time.Now().Add(most))
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+upgrade+"\r\n\r\n"); err != nil {
		conn.Close()
		return nil
	}
	return buffered{conn, rw.Reader}
}

// buffered is a connection of which something was read already.
type buffered struct {
	net.Conn
	r io.Reader
}

func (b buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// join passes on what the two say until one of them ends, ctx does or one may
// not sync here any more. first is what giver says first.
func (h *handover) join(ctx context.Context, giver, taker *taker, first <-chan []byte) {
	var once sync.Once
	over := make(chan struct{})
	end := func() { once.Do(func() { close(over); giver.Close(); taker.Close() }) }
	var all sync.WaitGroup
	all.Go(func() {
		defer end()
		b := make([]byte, 4<<10)
		taker.SetReadDeadline(time.Now().Add(takerSpeaks))
		n, err := taker.Read(b)
		if err != nil {
			return
		}
		taker.SetReadDeadline(time.Now().Add(giveWait))
		if _, err := giver.Write(b[:n]); err == nil {
			io.Copy(giver, io.LimitReader(taker, int64(mostSaid-n)))
		}
	})
	all.Go(func() {
		defer end()
		t := time.NewTicker(checkEvery)
		defer t.Stop()
		for {
			select {
			case <-over:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if !h.known(giver.by) || !h.known(taker.by) {
					return
				}
			}
		}
	})
	if b := <-first; len(b) > 0 {
		if _, err := taker.Write(b); err == nil {
			io.Copy(taker, io.LimitReader(giver, mostSaid))
		}
	}
	end()
	all.Wait()
}
