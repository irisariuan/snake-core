package capture

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// chanDev is a device whose inbound packets come from a channel. Read
// blocks until a packet arrives or the device is closed; writes are
// reported on out.
type chanDev struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newChanDev() *chanDev {
	return &chanDev{in: make(chan []byte, 16), out: make(chan []byte, 64), closed: make(chan struct{})}
}

func (d *chanDev) File() *os.File { return nil }
func (d *chanDev) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	select {
	case p := <-d.in:
		sizes[0] = copy(bufs[0][off:], p)
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}
func (d *chanDev) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		select {
		case d.out <- append([]byte(nil), b[off:]...):
		default:
		}
	}
	return len(bufs), nil
}
func (d *chanDev) MTU() (int, error)        { return 1420, nil }
func (d *chanDev) Name() (string, error)    { return "chan", nil }
func (d *chanDev) Events() <-chan tun.Event { return nil }
func (d *chanDev) Close() error             { d.once.Do(func() { close(d.closed) }); return nil }
func (d *chanDev) BatchSize() int           { return 1 }

// syn builds an IPv4 TCP SYN from src to dst.
func syn(src, dst netip.AddrPort) []byte {
	const tcpLen = header.TCPMinimumSize
	p := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(p)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(p)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	t := header.TCP(p[header.IPv4MinimumSize:])
	t.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     1000,
		DataOffset: tcpLen,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), tcpLen)
	t.SetChecksum(^t.CalculateChecksum(checksum.Combine(xsum, 0)))
	return p
}

// noUDP is for handlers that only expect TCP.
type noUDP struct{}

func (noUDP) UDP(_, _ netip.AddrPort, c net.Conn) { c.Close() }

// lateAccept accepts once the test says so, and reports what accept said.
type lateAccept struct {
	noUDP
	called chan struct{}
	start  chan struct{}
	got    chan error
}

// release lets the handler accept; it may be called more than once.
func (h lateAccept) release() {
	select {
	case <-h.start:
	default:
		close(h.start)
	}
}

func (h lateAccept) TCP(_, _ netip.AddrPort, accept func() (net.Conn, error), _ func()) {
	close(h.called)
	<-h.start
	c, err := accept()
	if c != nil {
		c.Close()
	}
	h.got <- err
}

// moreProcs makes the stack start several TCP processors, so the counts
// below mean something on a one-CPU runner too.
func moreProcs(t *testing.T) {
	prev := runtime.GOMAXPROCS(max(runtime.GOMAXPROCS(0), 4))
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
}

// Once Close returns, the stack's TCP processors have stopped: none is
// still in its loop, without waiting.
func TestCloseWaitsForProcessors(t *testing.T) {
	moreProcs(t)
	for i := 0; i < 20; i++ {
		if n := settle(0); n > 0 {
			t.Fatalf("%d TCP processors of earlier stacks still running", n)
		}
		c, err := New(newChanDev(), &rec{}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if n := processors(); n == 0 {
			t.Fatal("stack started no TCP processors")
		}
		c.Close()
		if n := running(); n > 0 {
			t.Fatalf("run %d: %d TCP processors still running after Close returned", i, n)
		}
	}
}

// A second Close, and one racing the first, return only once the stack
// has stopped too.
func TestConcurrentCloseWaits(t *testing.T) {
	moreProcs(t)
	if n := settle(0); n > 0 {
		t.Fatalf("%d TCP processors of earlier stacks still running", n)
	}
	c, err := New(newChanDev(), &rec{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	left := make([]int, 4)
	for i := range left {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Close()
			left[i] = running()
		}()
	}
	wg.Wait()
	for i, n := range left {
		if n > 0 {
			t.Fatalf("Close %d returned with %d TCP processors running", i, n)
		}
	}
}

// Close does not hang on a handshake in progress: the handler's accept
// is waiting for an ACK that never comes when Close runs, and both
// return promptly.
func TestCloseDuringHandshake(t *testing.T) {
	moreProcs(t)
	if n := settle(0); n > 0 {
		t.Fatalf("%d TCP processors of earlier stacks still running", n)
	}
	dev := newChanDev()
	h := lateAccept{called: make(chan struct{}), start: make(chan struct{}), got: make(chan error, 1)}
	c, err := New(dev, h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.release)
	t.Cleanup(func() { c.Close() })
	dev.in <- syn(netip.MustParseAddrPort("10.77.0.2:40000"), netip.MustParseAddrPort("192.0.2.1:443"))
	select {
	case <-h.called:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never called")
	}
	h.release()
	// The SYN-ACK on the device shows accept is waiting for the ACK.
	select {
	case p := <-dev.out:
		tcp := header.TCP(p[header.IPv4(p).HeaderLength():])
		if tcp.Flags() != header.TCPFlagSyn|header.TCPFlagAck {
			t.Fatalf("first packet out has flags %v, want SYN-ACK", tcp.Flags())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no SYN-ACK")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs with a handshake in progress")
	}
	select {
	case err := <-h.got:
		if err == nil {
			t.Fatal("accept succeeded on a closed stack")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accept hangs after Close")
	}
	if n := running(); n > 0 {
		t.Fatalf("%d TCP processors still running after Close returned", n)
	}
}

// accept called only after Close fails at once instead of waiting for a
// handshake that can no longer happen.
func TestAcceptAfterClose(t *testing.T) {
	dev := newChanDev()
	h := lateAccept{called: make(chan struct{}), start: make(chan struct{}), got: make(chan error, 1)}
	c, err := New(dev, h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.release)
	t.Cleanup(func() { c.Close() })
	dev.in <- syn(netip.MustParseAddrPort("10.77.0.2:40001"), netip.MustParseAddrPort("192.0.2.1:443"))
	select {
	case <-h.called:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never called")
	}
	c.Close()
	h.release()
	select {
	case err := <-h.got:
		if err == nil {
			t.Fatal("accept succeeded on a closed stack")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accept hangs after Close")
	}
}

// An established connection the handler still holds ends with Close.
func TestCloseEndsHeldConnection(t *testing.T) {
	moreProcs(t)
	local := []netip.Addr{netip.MustParseAddr("10.77.0.2")}
	dev, tnet, err := newNetTUN(local)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 1)
	c, err := New(dev, holdTCP{held: held}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	pc, err := tnet.DialTCPAddrPort(netip.MustParseAddrPort("192.0.2.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var conn net.Conn
	select {
	case conn = <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("handler got no connection")
	}
	defer conn.Close()
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs with a connection held")
	}
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("read on the held connection succeeded after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held connection still open after Close")
	}
	// No processor count here: the program side's own gVisor stack
	// (wireguard-go's netstack, closed by Close through the device)
	// does not wait for its processors.
}

type holdTCP struct {
	noUDP
	held chan net.Conn
}

func (h holdTCP) TCP(_, _ netip.AddrPort, accept func() (net.Conn, error), _ func()) {
	if c, err := accept(); err == nil {
		h.held <- c
	}
}

func newNetTUN(local []netip.Addr) (tun.Device, *netstack.Net, error) {
	return netstack.CreateNetTUN(local, nil, 1420)
}

// Close waits for the protocols listed by number; they must be the ones
// the stack was built with, or one would go unwaited (or Close would
// call Wait on nil).
func TestProtocolListsMatch(t *testing.T) {
	s := stack.New(stack.Options{NetworkProtocols: networkProtocols, TransportProtocols: transportProtocols})
	defer s.Destroy()
	if len(networkNumbers) != len(networkProtocols) || len(transportNumbers) != len(transportProtocols) {
		t.Fatalf("%d/%d network and %d/%d transport protocols listed by number", len(networkNumbers), len(networkProtocols), len(transportNumbers), len(transportProtocols))
	}
	seen := map[tcpip.NetworkProtocolNumber]bool{}
	for _, n := range networkNumbers {
		if s.NetworkProtocolInstance(n) == nil || seen[n] {
			t.Fatalf("network protocol %d not in the stack, or listed twice", n)
		}
		seen[n] = true
	}
	seenT := map[tcpip.TransportProtocolNumber]bool{}
	for _, n := range transportNumbers {
		if s.TransportProtocolInstance(n) == nil || seenT[n] {
			t.Fatalf("transport protocol %d not in the stack, or listed twice", n)
		}
		seenT[n] = true
	}
}

// A handshake that Stack.Close did not abort (its endpoint registered
// after Close's abort, which a test cannot time) still ends at once:
// Close wakes every accept in progress. Here only that wake runs, on a
// stack that is otherwise still up.
func TestCloseWakesUnabortedHandshake(t *testing.T) {
	dev := newChanDev()
	h := lateAccept{called: make(chan struct{}), start: make(chan struct{}), got: make(chan error, 1)}
	c, err := New(dev, h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.release)
	t.Cleanup(func() { c.Close() })
	dev.in <- syn(netip.MustParseAddrPort("10.77.0.2:40002"), netip.MustParseAddrPort("192.0.2.1:443"))
	select {
	case <-h.called:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never called")
	}
	h.release()
	select {
	case <-dev.out: // SYN-ACK: accept waits for the ACK
	case <-time.After(5 * time.Second):
		t.Fatal("no SYN-ACK")
	}
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	c.wakeAccepts()
	select {
	case err := <-h.got:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept said %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accept still waits for its handshake after the wake")
	}
	c.mu.Lock()
	left := len(c.accepting)
	c.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d accepts still listed", left)
	}
}
