package wg

import (
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// batchSize is how many packets the WireGuard device takes from the
// network stack in one read at most.
const batchSize = 64

// batched makes the network stack's device hand over every packet that
// is waiting in one read. The stack's own device gives one packet per
// read, so WireGuard encrypts and sends one packet at a time; with
// batches it does that work for many packets at once and sends them
// with one system call. That pays for the price of the queue in
// between (a second copy of each packet and a goroutine): measured on
// Linux, uploads through the helper went from 475 to 794 Mbit/s.
type batched struct {
	tun.Device
	q    chan *[]byte // packets read from the stack; closed when it ends
	pool sync.Pool    // *[]byte with room for one packet
	once sync.Once
	done chan struct{} // closed by Close
}

func newBatched(dev tun.Device, mtu int) *batched {
	b := &batched{Device: dev, q: make(chan *[]byte, 4*batchSize), done: make(chan struct{})}
	b.pool.New = func() any { p := make([]byte, mtu+64); return &p }
	go b.fill()
	return b
}

// fill reads the stack's packets into the queue. A full queue makes the
// stack wait, as the stack's own device does when nobody reads.
func (b *batched) fill() {
	defer close(b.q)
	bufs, sizes := make([][]byte, 1), []int{0}
	for {
		bp := b.pool.Get().(*[]byte)
		bufs[0] = (*bp)[:cap(*bp)]
		n, err := b.Device.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if n != 1 || sizes[0] == 0 {
			b.pool.Put(bp)
			continue
		}
		*bp = bufs[0][:sizes[0]]
		select {
		case b.q <- bp:
		case <-b.done:
			// Closing: nobody takes the queue any more, but the
			// stack must not be left waiting with a packet in its
			// hands (its Close would wait for that sender), so
			// keep taking its packets until its Read fails.
			b.pool.Put(bp)
		}
	}
}

// Close lets fill drop what the stack still sends, then closes the stack.
func (b *batched) Close() error {
	b.once.Do(func() { close(b.done) })
	return b.Device.Close()
}

func (b *batched) BatchSize() int { return batchSize }

func (b *batched) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	bp, ok := <-b.q
	if !ok {
		return 0, os.ErrClosed
	}
	n := 0
	for {
		sizes[n] = copy(bufs[n][offset:], *bp)
		b.pool.Put(bp)
		n++
		if n == len(bufs) {
			return n, nil
		}
		select {
		case bp, ok = <-b.q:
			if !ok {
				return n, nil
			}
		default:
			return n, nil
		}
	}
}
