//go:build darwin

package mobile

import (
	"errors"
	"runtime"
	"runtime/debug"
	"sync"

	"github.com/irisariuan/snake-core/platform"
)

// iPhone and iPad. The core runs inside the app's packet tunnel
// extension. Apple's API hands packets over as data, not through a
// descriptor, so instead of Start(fd) there is StartFlow with a sink
// for the packets going back to the system, and Inject for the ones
// coming from it.
//
// Of Host, the iPhone app only needs Log: sockets are kept out of the
// tunnel by binding them to the real interface here (SetNetwork says
// which), iOS does not name the app behind a connection, and the
// resolvers and the router come through SetNetwork too. Protect, App,
// Gateway and Resolvers of the app's Host are not called.

// PacketSink receives the packets for the device's apps, one IP packet
// per call. The slice is only valid during the call.
type PacketSink interface {
	Packet(packet []byte)
}

// PacketBatchSink receives the packets for the device's apps several at
// a time: batch is a run of packets, each preceded by its length as
// two bytes, big-endian. The slice is only valid during the call.
type PacketBatchSink interface {
	Packets(batch []byte)
}

// apple is the iPhone side of a Core.
type apple struct {
	mu   sync.Mutex
	host *platform.AppleHost
	dev  *platform.ChanDevice
}

var apples sync.Map // *Core -> *apple

func (c *Core) apple() *apple {
	// Load first: Inject asks for every packet, and LoadOrStore would
	// build a new apple each time only to throw it away.
	if a, ok := apples.Load(c); ok {
		return a.(*apple)
	}
	a, _ := apples.LoadOrStore(c, &apple{host: &platform.AppleHost{}})
	return a.(*apple)
}

// SetNetwork tells the core which real interface to use ("en0" and its
// index, from NWPathMonitor) and the real network's resolvers
// (addresses separated by commas). Call it before StartFlow and at
// every change of the path; while routing, a changed network gives the
// tunnels new sessions at once.
func (c *Core) SetNetwork(ifName string, ifIndex int, resolvers string) {
	if c.apple().host.SetNetwork(ifName, ifIndex, parseAddrs(resolvers)) {
		c.NetworkChanged()
	}
}

// StartFlow routes the packets handed to Inject until Stop. The
// extension must have given the virtual interface the addresses and
// resolvers of TunSetup.
func (c *Core) StartFlow(sink PacketSink) error {
	if sink == nil {
		return errors.New("no packet sink")
	}
	return c.startFlow(platform.NewChanDevice("snake", platform.MTU, 1024, sink.Packet))
}

// StartBatchFlow is StartFlow with packets going back to the system
// several at a time (all the packets of one write of the core), so the
// extension can give them to NEPacketTunnelFlow.writePackets in one
// call instead of one call per packet.
func (c *Core) StartBatchFlow(sink PacketBatchSink) error {
	if sink == nil {
		return errors.New("no packet sink")
	}
	return c.startFlow(platform.NewChanDeviceBatch("snake", platform.MTU, 1024, func(bufs [][]byte, offset int) {
		bp := batchPool.Get().(*[]byte)
		b := appendBatch((*bp)[:0], bufs, offset)
		sink.Packets(b)
		*bp = b
		batchPool.Put(bp)
	}))
}

// Buffers for StartBatchFlow's batches. One writer per stack today; a
// pool stays right if there are ever several.
var batchPool = sync.Pool{New: func() any {
	b := make([]byte, 0, 32*(platform.MTU+2))
	return &b
}}

func (c *Core) startFlow(dev *platform.ChanDevice) error {
	if runtime.GOOS == "ios" {
		// iOS ends a tunnel extension that uses too much memory. The
		// limit makes Go collect sooner instead of growing.
		debug.SetMemoryLimit(32 << 20)
	}
	a := c.apple()
	// The device is set while start holds the core's lock, so a Stop
	// that follows clears this device and not an older one.
	return c.start(platform.NewHosted(dev, "snake", a.host), func() {
		a.mu.Lock()
		a.dev = dev
		a.mu.Unlock()
	})
}

// dropFlow forgets the stopped core's device, so Inject no longer hands
// packets to it. Called with c.mu held (Stop).
func (c *Core) dropFlow() {
	a := c.apple()
	a.mu.Lock()
	a.dev = nil
	a.mu.Unlock()
}

// Inject hands over one IP packet the system routed into the tunnel.
// The packet is copied.
func (c *Core) Inject(packet []byte) {
	a := c.apple()
	a.mu.Lock()
	dev := a.dev
	a.mu.Unlock()
	if dev != nil {
		dev.Inject(packet)
	}
}
