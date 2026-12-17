package platform

import (
	"errors"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// ChanDevice is a virtual interface without a file descriptor: the
// host hands it the packets the system routed into the interface
// (Inject) and receives the packets to give back to the system (the
// out function). The iPhone's packet tunnel works this way: Apple's
// API passes packets as data, not through a descriptor.
type ChanDevice struct {
	name string
	mtu  int
	out  func(packet []byte)
	// outBatch, when set, takes the place of out: one call per Write
	// with all its packets (bufs[i][offset:]).
	outBatch func(bufs [][]byte, offset int)

	in     chan []byte
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
	pool   sync.Pool
}

// NewChanDevice makes a device. out is called with one IP packet at a
// time; the slice is only valid during the call. queue is how many
// packets may wait to be read before Inject drops (as a full interface
// queue would).
func NewChanDevice(name string, mtu, queue int, out func(packet []byte)) *ChanDevice {
	d := &ChanDevice{name: name, mtu: mtu, out: out, in: make(chan []byte, queue),
		events: make(chan tun.Event, 1), done: make(chan struct{})}
	d.pool.New = func() any { b := make([]byte, 0, mtu+64); return &b }
	d.events <- tun.EventUp
	return d
}

// NewChanDeviceBatch makes a device that gives back the packets of
// one Write in one call of out: the packets are bufs[i][offset:], and
// bufs is only valid during the call. For hosts where handing over
// packets costs per call (the iPhone's NEPacketTunnelFlow.writePackets
// takes an array).
func NewChanDeviceBatch(name string, mtu, queue int, out func(bufs [][]byte, offset int)) *ChanDevice {
	d := NewChanDevice(name, mtu, queue, nil)
	d.outBatch = out
	return d
}

// Inject hands the device one IP packet from the system. The packet is
// copied. It reports false when the packet was dropped: the device is
// closed, the packet is larger than the device takes, or the queue is
// full.
func (d *ChanDevice) Inject(packet []byte) bool {
	if len(packet) == 0 || len(packet) > d.mtu+64 {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
	}
	bp := d.pool.Get().(*[]byte)
	b := append((*bp)[:0], packet...)
	select {
	case d.in <- b:
		return true
	default:
		*bp = b
		d.pool.Put(bp)
		return false
	}
}

func (d *ChanDevice) File() *os.File { return nil }

func (d *ChanDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	take := func(i int, p []byte) {
		sizes[i] = copy(bufs[i][offset:], p)
		p = p[:0]
		d.pool.Put(&p)
	}
	select {
	case <-d.done:
		return 0, os.ErrClosed
	case p := <-d.in:
		take(0, p)
	}
	n := 1
	for n < len(bufs) {
		select {
		case p := <-d.in:
			take(n, p)
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

func (d *ChanDevice) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.done:
		return 0, os.ErrClosed
	default:
	}
	for i, b := range bufs {
		if len(b) < offset {
			if d.outBatch != nil && i > 0 {
				// The packets before it still go, so n counts them.
				d.outBatch(bufs[:i], offset)
			}
			return i, errors.New("short packet buffer")
		}
		if d.outBatch == nil {
			d.out(b[offset:])
		}
	}
	if d.outBatch != nil {
		d.outBatch(bufs, offset)
	}
	return len(bufs), nil
}

func (d *ChanDevice) MTU() (int, error)        { return d.mtu, nil }
func (d *ChanDevice) Name() (string, error)    { return d.name, nil }
func (d *ChanDevice) Events() <-chan tun.Event { return d.events }
func (d *ChanDevice) BatchSize() int           { return 32 }

func (d *ChanDevice) Close() error {
	d.once.Do(func() {
		close(d.done)
		close(d.events)
	})
	return nil
}
