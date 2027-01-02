// Package capture turns the packets of a virtual interface into
// connections the core can decide about.
//
// The device's traffic is routed into a TUN interface. A userspace
// network stack (gVisor) terminates every TCP connection and UDP
// conversation that arrives there, whatever its destination, and hands it
// to a Handler together with the address the program was really talking
// to. The handler then opens the matching outside connection where the
// policy says: directly, through a tunnel, or not at all.
package capture

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Handler receives the captured connections. Both methods are called on
// their own goroutine.
type Handler interface {
	// TCP is called for a new TCP connection from src to dst before it
	// is answered. accept completes the handshake and returns the
	// program's side of the connection; reject refuses it with a reset.
	// Exactly one of them must be called.
	TCP(src, dst netip.AddrPort, accept func() (net.Conn, error), reject func())
	// UDP is called for the first datagram of a conversation from src
	// to dst. conn carries its datagrams; the handler closes it.
	UDP(src, dst netip.AddrPort, conn net.Conn)
}

// offset is the room left in front of each packet: a TUN device may put
// its own header there (4 bytes on macOS, 10 on Linux with offloads).
// wireguard-go uses 16 for the same purpose.
const offset = 16

const nic = 1

// Stack is a running capture.
type Stack struct {
	dev     tun.Device
	ep      *channel.Endpoint
	s       *stack.Stack
	mtu     int
	h       Handler
	note    *channel.NotificationHandle
	writeCh chan struct{}

	close    sync.Once
	closeErr error
	done     chan struct{}

	// mu guards closing and accepting: the waiter queues of handshakes
	// that accept has started and that have not returned yet. Close
	// wakes them (see wakeAccepts).
	mu        sync.Mutex
	closing   bool
	accepting map[*waiter.Queue]struct{}
}

// Options tune a Stack.
type Options struct {
	// MaxPending is the number of TCP connections that may wait for the
	// handler's decision at once (default 2048).
	MaxPending int
}

// New starts capturing on dev. It owns dev from then on: Close closes it.
// When New fails it has not started anything and dev stays the caller's
// to close.
func New(dev tun.Device, h Handler, o Options) (*Stack, error) {
	mtu, err := dev.MTU()
	if err != nil {
		return nil, fmt.Errorf("device MTU: %w", err)
	}
	if o.MaxPending <= 0 {
		o.MaxPending = 2048
	}
	c := &Stack{dev: dev, mtu: mtu, h: h, done: make(chan struct{}), writeCh: make(chan struct{}, 1), accepting: map[*waiter.Queue]struct{}{}}
	// stack.New already starts the TCP protocol's processor goroutines
	// (one per GOMAXPROCS), so a failure after it must tear the stack
	// down again.
	c.s = stack.New(stack.Options{
		NetworkProtocols:   networkProtocols,
		TransportProtocols: transportProtocols,
	})
	c.ep = channel.New(2048, uint32(mtu), "")
	if err := configure(c, o); err != nil {
		c.s.Destroy()
		c.ep.Close()
		return nil, err
	}
	c.note = c.ep.AddNotify(c)
	go c.writer()
	go c.pump()
	return c, nil
}

// The stack's protocols. The numbers are what Close waits for, so they
// must list the same protocols as the factories (a test checks this).
var (
	networkProtocols   = []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}
	networkNumbers     = []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber}
	transportProtocols = []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6}
	transportNumbers   = []tcpip.TransportProtocolNumber{tcp.ProtocolNumber, udp.ProtocolNumber, icmp.ProtocolNumber4, icmp.ProtocolNumber6}
)

// configure sets up the stack's options, NIC and handlers. A variable so
// a test can make it fail.
var configure = func(c *Stack, o Options) error {
	sack := tcpip.TCPSACKEnabled(true)
	if e := c.s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		return fmt.Errorf("TCP SACK: %v", e)
	}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if e := c.s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate); e != nil {
		return fmt.Errorf("TCP moderate receive buffer: %v", e)
	}
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	if e := c.s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf); e != nil {
		return fmt.Errorf("TCP receive buffer: %v", e)
	}
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	if e := c.s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf); e != nil {
		return fmt.Errorf("TCP send buffer: %v", e)
	}
	if e := c.s.CreateNIC(nic, c.ep); e != nil {
		return fmt.Errorf("CreateNIC: %v", e)
	}
	// Accept packets for any destination and answer from any address:
	// the stack stands in for every server the device talks to.
	if e := c.s.SetPromiscuousMode(nic, true); e != nil {
		return fmt.Errorf("promiscuous mode: %v", e)
	}
	if e := c.s.SetSpoofing(nic, true); e != nil {
		return fmt.Errorf("spoofing: %v", e)
	}
	c.s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	c.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(c.s, 1<<20, o.MaxPending, c.tcp).HandlePacket)
	c.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(c.s, c.udp).HandlePacket)
	return nil
}

// pump moves packets from the device into the stack.
func (c *Stack) pump() {
	defer c.Close()
	n := c.dev.BatchSize()
	bufs, sizes := make([][]byte, n), make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, offset+c.mtu+64)
	}
	for {
		got, err := c.dev.Read(bufs, sizes, offset)
		for i := 0; i < got; i++ {
			p := bufs[i][offset : offset+sizes[i]]
			if len(p) == 0 {
				continue
			}
			// The stack keeps the packet: MakeWithData copies it,
			// so the read buffer is free for the next read.
			pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			switch p[0] >> 4 {
			case 4:
				c.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
			case 6:
				c.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
			}
			pkb.DecRef()
		}
		if err != nil {
			if errors.Is(err, tun.ErrTooManySegments) {
				continue
			}
			return
		}
	}
}

// Inject gives the stack an IPv4 packet that did not come by the device
// (platform.PacketSource). It keeps nothing of p.
func (c *Stack) Inject(p []byte) {
	select {
	case <-c.done:
		return
	default:
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	c.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	pkb.DecRef()
}

// WriteNotify wakes writer when the stack has packets for the device
// (channel.Notification).
func (c *Stack) WriteNotify() {
	select {
	case c.writeCh <- struct{}{}:
	default:
	}
}

// writer drains outbound packets from the stack in batches and writes
// them to the device, keeping device syscalls off the stack's own
// goroutines.
func (c *Stack) writer() {
	batch := c.dev.BatchSize()
	if batch < 1 {
		batch = 1
	}
	raw := make([][]byte, batch)
	for i := range raw {
		raw[i] = make([]byte, offset+c.mtu)
	}
	out := make([][]byte, 0, batch)
	for {
		select {
		case <-c.done:
			return
		case <-c.writeCh:
		}
		for {
			out = out[:0]
			for len(out) < batch {
				pkt := c.ep.Read()
				if pkt == nil {
					break
				}
				if pkt.Size() > c.mtu {
					pkt.DecRef()
					continue
				}
				// Straight from the stack's memory into the write
				// buffer: one copy, nothing allocated to hold it.
				buf := raw[len(out)][:offset]
				views, skip := pkt.AsViewList()
				for v := views.Front(); v != nil; v = v.Next() {
					part := v.AsSlice()
					if skip >= len(part) {
						skip -= len(part)
						continue
					}
					buf = append(buf, part[skip:]...)
					skip = 0
				}
				pkt.DecRef()
				out = append(out, buf)
			}
			if len(out) == 0 {
				break
			}
			if _, err := c.dev.Write(out, offset); err != nil {
				select {
				case <-c.done:
					return
				default:
				}
			}
			if len(out) < batch {
				break
			}
		}
	}
}

// ErrAbandoned is what accept returns when the program gave up on the
// connection attempt before it was answered, typically because another
// attempt of the same program (another address) connected first.
var ErrAbandoned = errors.New("the app no longer wanted this attempt")

func (c *Stack) tcp(r *tcp.ForwarderRequest) {
	id := r.ID()
	// For the stack the program is the remote side, and the server the
	// program wants is the local side.
	src, dst := addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort)
	var once sync.Once
	accept := func() (conn net.Conn, err error) {
		err = errors.New("connection already answered")
		once.Do(func() {
			wq := new(waiter.Queue)
			c.mu.Lock()
			if c.closing {
				c.mu.Unlock()
				r.Complete(true)
				err = fmt.Errorf("accept %v: %w", dst, net.ErrClosed)
				return
			}
			c.accepting[wq] = struct{}{}
			c.mu.Unlock()
			ep, e := r.CreateEndpoint(wq)
			c.mu.Lock()
			delete(c.accepting, wq)
			closing := c.closing
			c.mu.Unlock()
			if closing {
				// Close ran meanwhile. A handshake it woke failed; one
				// that connected may have registered after Close
				// aborted the stack's endpoints: end it here.
				if e == nil {
					ep.Abort()
				}
				r.Complete(true)
				err = fmt.Errorf("accept %v: %w", dst, net.ErrClosed)
				return
			}
			if e != nil {
				r.Complete(true)
				err = fmt.Errorf("accept %v: %v", dst, e)
				// The program answered our SYN-ACK with a reset: it no
				// longer wants this attempt (Happy Eyeballs, RFC 8305
				// section 5: once one attempt connects, the others
				// are cancelled).
				if _, ok := e.(*tcpip.ErrConnectionRefused); ok {
					err = fmt.Errorf("%w (%v)", ErrAbandoned, err)
				}
				return
			}
			r.Complete(false)
			ep.SocketOptions().SetKeepAlive(true)
			conn, err = &tcpConn{gonet.NewTCPConn(wq, ep), ep}, nil
		})
		return
	}
	reject := func() { once.Do(func() { r.Complete(true) }) }
	go c.h.TCP(src, dst, accept, reject)
}

// tcpConn is the program's side of a connection.
type tcpConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

// Reset closes the connection with a reset: the program sees that it was broken
// off, not that all has arrived.
func (c *tcpConn) Reset() error {
	c.ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true}) // with no time to linger
	return c.Close()
}

func (c *Stack) udp(r *udp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, e := r.CreateEndpoint(&wq)
	if e != nil {
		return
	}
	go c.h.UDP(addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort), gonet.NewUDPConn(&wq, ep))
}

func addrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip.Unmap(), port)
}

// Done is closed when the capture stopped (Close, or the device failed).
func (c *Stack) Done() <-chan struct{} { return c.done }

// Close stops the capture and closes the device. It returns once gVisor's
// protocol goroutines (the TCP processors) have stopped; calls made
// while one Close is running wait for it too. The capture's own pump and
// writer goroutines are not waited for (pump calls Close itself): they
// stop on their own, and by then the device is closed and the stack has
// no NIC, so they can no longer move a packet.
func (c *Stack) Close() error {
	c.close.Do(func() {
		c.mu.Lock()
		c.closing = true
		c.mu.Unlock()
		close(c.done)
		c.closeErr = c.dev.Close()
		c.ep.RemoveNotify(c.note)
		c.s.RemoveNIC(nic)
		// Close aborts every endpoint and tells the protocols to stop;
		// it does not wait for them (gVisor's Stack.Close/Wait).
		c.s.Close()
		c.wakeAccepts()
		c.ep.Close()
		c.waitProtocols()
	})
	return c.closeErr
}

// wakeAccepts ends the handshakes that accept is still waiting on.
//
// Stack.Close aborts the endpoints registered when it runs, but a
// handshake that looked up its route before RemoveNIC can register its
// endpoint after that, and would then wait for an ACK that can no longer
// arrive until its SYN-ACK retries give up (about a minute). gVisor's
// forwarder (listenContext.performHandshake) waits on the queue passed
// to CreateEndpoint for a writable event, registered before it looks up
// the route; on waking it closes an endpoint that is not connected and
// returns an error. So a writable event sent here, after RemoveNIC,
// reaches every handshake that got a route, and the rest fail to find
// one.
func (c *Stack) wakeAccepts() {
	c.mu.Lock()
	qs := make([]*waiter.Queue, 0, len(c.accepting))
	for q := range c.accepting {
		qs = append(qs, q)
	}
	c.mu.Unlock()
	for _, q := range qs {
		q.Notify(waiter.WritableEvents)
	}
}

// waitProtocols waits until the stack's protocols have stopped their
// goroutines: the TCP processors (one per GOMAXPROCS, started by
// stack.New) are the ones that otherwise outlive Close.
//
// It does not use the stack's Wait (or Destroy), which also waits for
// every registered endpoint to reach CLOSED or ERROR, including the
// connections the handlers still hold. TCP endpoints in this gVisor have
// no goroutines of their own; their work runs on the processors waited
// for here. Their timers (handshake retransmit, keepalive, FIN-WAIT-2,
// TIME-WAIT) may still fire after Close, on runtime timer goroutines;
// anything they send ends in the closed channel queue.
func (c *Stack) waitProtocols() {
	for _, n := range transportNumbers {
		c.s.TransportProtocolInstance(n).Wait()
	}
	for _, n := range networkNumbers {
		c.s.NetworkProtocolInstance(n).Wait()
	}
}
