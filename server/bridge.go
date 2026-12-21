package server

import (
	"sync"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"

	"github.com/irisariuan/snake-core/platform"
)

// bridge joins the snakey server's data path (tunnel.Router) to a
// capture stack of this module: the packets devices send go into the
// stack, which turns them into connections for the engine, and the
// stack's answers go back to the router. No interface of the operating
// system is involved, so the server needs no forwarding, NAT or TUN.
type bridge struct {
	dev  *platform.ChanDevice // the capture stack's side
	out  chan []byte          // packets from the stack, for Read
	done chan struct{}
	once sync.Once
	pool sync.Pool
}

// bridgeQueue is how many packets from the stack may wait for the
// router; more are dropped, as a full interface queue would.
const bridgeQueue = 1024

func newBridge(mtu int) *bridge {
	b := &bridge{out: make(chan []byte, bridgeQueue), done: make(chan struct{})}
	b.pool.New = func() any { p := make([]byte, 0, mtu+64); return &p }
	b.dev = platform.NewChanDevice("snakey-server", mtu, bridgeQueue, b.fromStack)
	return b
}

// fromStack takes a packet the stack sends to a device. p is only valid
// during the call.
func (b *bridge) fromStack(p []byte) {
	bp := b.pool.Get().(*[]byte)
	buf := append((*bp)[:0], p...)
	select {
	case b.out <- buf:
	default:
		*bp = buf
		b.pool.Put(bp)
	}
}

// Read implements tunnel.Device: the next packet for a device.
func (b *bridge) Read(p []byte) (int, error) {
	select {
	case <-b.done:
		return 0, tunnel.ErrClosed
	case buf := <-b.out:
		n := copy(p, buf)
		buf = buf[:0]
		b.pool.Put(&buf)
		return n, nil
	}
}

// Write implements tunnel.Device: a packet from a device. A packet the
// stack has no room for is dropped.
func (b *bridge) Write(p []byte) (int, error) {
	select {
	case <-b.done:
		return 0, tunnel.ErrClosed
	default:
	}
	b.dev.Inject(p)
	return len(p), nil
}

// Close ends Read and Write; the capture stack closes dev.
func (b *bridge) Close() error {
	b.once.Do(func() { close(b.done) })
	return nil
}
