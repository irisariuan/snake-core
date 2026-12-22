//go:build windows

package platform

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/irisariuan/snake-core/inbound"
	"golang.org/x/sys/windows"
)

// Devices on the interface this computer reaches the Internet by.
//
// Windows cannot forward there: with forwarding on, it sends this
// computer's own packets by the routes as well, whatever interface or
// address their socket names, so the helper's went back into the
// adapter (seen on Windows Server 2025: a packet trace shows them there
// with their time to live lowered, and not on the network. WeakHostSend
// off, other routes, or FwpmConnectionPolicyAdd0 do not change it).
//
// So forwarding is kept off there and the helper reads the devices'
// packets itself: a raw socket with SIO_RCVALL gets every IPv4 packet
// that comes to the interface, also one for another address, which
// Windows itself drops ("a socket ... to receive all IPv4 or IPv6
// packets passing through a network interface", Winsock's SIO_RCVALL;
// RCVALL_IPLEVEL does not put the network card in promiscuous mode).
// The answers go out through the adapter as elsewhere: only the
// interface a packet comes in on needs forwarding. (Seen on Windows
// Server 2022 and 2025.)
//
// It fails closed: Windows forwards nothing from there, whether the
// helper runs or not.

const (
	sioRcvall     = 0x98000001 // _WSAIOW(IOC_VENDOR,1), mstcpip.h
	rcvallIPLevel = 3
	// devReadBuffer holds what comes while the reader is busy.
	devReadBuffer = 8 << 20
)

// devFirewall is the Windows Firewall rule that lets the socket get the
// packets: without one, the firewall drops them before it. It is for
// this program, from the devices and to other networks only, so it opens
// no port of this computer's.
const devFirewall = "Snake gateway"

// testReal names an interface to read the devices' packets on though it
// is not the real network's: for the end-to-end test only, set by its
// build (-ldflags -X).
var testReal string

// devReader gives the devices' packets on one interface to the capture.
type devReader struct {
	addr netip.Addr
	take atomic.Pointer[devPackets]
	give func([]byte)
	sock windows.Handle
	stop windows.Handle // event: stop reading
	done chan struct{}  // closed when it has stopped, with err set
	err  error

	// What the system writes to while a read is under way: here, not on
	// the goroutine's stack, which can move.
	ov    windows.Overlapped
	wsa   windows.WSABuf
	n     uint32
	flags uint32
	waits [2]windows.Handle // stop, ov.HEvent
	buf   [65535]byte
}

func newDevReader(addr netip.Addr, take *devPackets, give func([]byte)) (*devReader, error) {
	r := &devReader{addr: addr, give: give, done: make(chan struct{})}
	r.take.Store(take)
	r.wsa = windows.WSABuf{Len: uint32(len(r.buf)), Buf: &r.buf[0]}
	var err error
	if r.sock, err = windows.WSASocket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP, nil, 0, windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT); err != nil {
		return nil, fmt.Errorf("read the devices' packets: %w", err)
	}
	fail := func(what string, err error) (*devReader, error) {
		r.closeHandles()
		return nil, fmt.Errorf("read the devices' packets: %s: %w", what, err)
	}
	if err := windows.SetsockoptInt(r.sock, windows.SOL_SOCKET, windows.SO_RCVBUF, devReadBuffer); err != nil {
		return fail("buffer", err)
	}
	if err := windows.Bind(r.sock, &windows.SockaddrInet4{Addr: addr.As4()}); err != nil {
		return fail(addr.String(), err)
	}
	in, n := uint32(rcvallIPLevel), uint32(0)
	if err := windows.WSAIoctl(r.sock, sioRcvall, (*byte)(unsafe.Pointer(&in)), 4, nil, 0, &n, nil, 0); err != nil {
		return fail("SIO_RCVALL", err)
	}
	if r.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return fail("event", err)
	}
	if r.ov.HEvent, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return fail("event", err)
	}
	r.waits = [2]windows.Handle{r.stop, r.ov.HEvent}
	go r.run()
	return r, nil
}

func (r *devReader) closeHandles() {
	windows.Closesocket(r.sock)
	for _, h := range []windows.Handle{r.stop, r.ov.HEvent} {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
}

// run reads until close or an error. A read under way is canceled when
// its thread ends, so it keeps its thread.
func (r *devReader) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(r.done)
	for {
		n, err := r.read()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if errors.Is(err, windows.WSAEMSGSIZE) {
			continue
		}
		if err != nil {
			r.err = err
			return
		}
		if p := r.buf[:n]; r.take.Load().take(p) {
			r.give(p)
		}
	}
}

// read waits for the next packet (os.ErrClosed: for close).
func (r *devReader) read() (int, error) {
	r.flags = 0
	err := windows.WSARecv(r.sock, &r.wsa, 1, &r.n, &r.flags, &r.ov, nil)
	if err == nil {
		// Under load, reads never wait: look for the stop here too.
		if ev, _ := windows.WaitForSingleObject(r.stop, 0); ev == windows.WAIT_OBJECT_0 {
			return 0, os.ErrClosed
		}
		return int(r.n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	ev, err := windows.WaitForMultipleObjects(r.waits[:], false, windows.INFINITE)
	if err != nil || ev == windows.WAIT_OBJECT_0 {
		// The system must be done with the buffer before it goes.
		windows.CancelIoEx(r.sock, &r.ov)
		windows.WSAGetOverlappedResult(r.sock, &r.ov, &r.n, true, &r.flags)
		if err != nil {
			return 0, err
		}
		return 0, os.ErrClosed
	}
	if err := windows.WSAGetOverlappedResult(r.sock, &r.ov, &r.n, false, &r.flags); err != nil {
		return 0, err
	}
	return int(r.n), nil
}

// ended: it stopped by itself (the interface went away).
func (r *devReader) ended() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// close stops it; nothing is given any more once it returns.
func (r *devReader) close() {
	windows.SetEvent(r.stop)
	<-r.done
	r.closeHandles()
}

// SetPackets says where the devices' packets go (PacketSource).
func (w *win) SetPackets(give func([]byte)) {
	w.fwMu.Lock()
	defer w.fwMu.Unlock()
	w.give = give
}

// localNets are this computer's addresses, and the networks of its
// interfaces that are up.
func localNets() (own []netip.Addr, up []netip.Prefix, err error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, nil, err
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				own = append(own, p.Addr())
				if ifc.Flags&net.FlagUp != 0 {
					up = append(up, p)
				}
			}
		}
	}
	return own, up, nil
}

// readLocked has a reader on each of fw's interfaces Windows does not
// forward on, and the firewall let them. Called at every look, it
// follows this computer's networks and starts a reader that ended again.
// w.fwMu is held.
func (w *win) readLocked(fw *forwarding) error {
	if !fw.reads() {
		return nil
	}
	if w.give == nil {
		return errors.New("nothing takes the devices' packets")
	}
	own, up, err := localNets()
	if err != nil {
		if len(w.readers) > 0 {
			return nil // unreadable this time: as before
		}
		return fmt.Errorf("this computer's networks: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	takes := map[uint64]*devPackets{}
	var rules []inbound.Rule
	for _, in := range fw.Ins {
		if !in.Read {
			continue
		}
		d := newDevPackets(in.Nets, own, up, in.mtu)
		takes[in.LUID] = d
		nets := make([]string, len(in.Nets))
		for i, n := range in.Nets {
			nets[i] = n.String()
		}
		rules = append(rules, inbound.Rule{Name: devFirewall, Program: self, Any: true, RemoteIP: strings.Join(nets, ","), LocalIP: d.ranges()})
	}
	same := slices.EqualFunc(rules, w.fwRules, func(a, b inbound.Rule) bool { return a.RemoteIP == b.RemoteIP && a.LocalIP == b.LocalIP })
	if !same || time.Since(w.fwRulesAt) > 30*time.Second && !inbound.Has(devFirewall) {
		// Without the rule the devices get nowhere, unless the firewall
		// is off: that is no reason to stop.
		if err := inbound.Set([]string{devFirewall}, rules); err != nil {
			log.Printf("gateway: %v", err)
		}
		w.fwRules, w.fwRulesAt = rules, time.Now()
	} else if time.Since(w.fwRulesAt) > 30*time.Second {
		w.fwRulesAt = time.Now()
	}
	for _, in := range fw.Ins {
		if !in.Read {
			continue
		}
		if r := w.readers[in.LUID]; r != nil {
			if !r.ended() {
				r.take.Store(takes[in.LUID])
				continue
			}
			log.Printf("gateway: reading the devices' packets on %s ended, starting again: %v", in.Lan, r.err)
			r.close()
			delete(w.readers, in.LUID)
		}
		i := slices.IndexFunc(in.own, func(a netip.Addr) bool {
			return slices.ContainsFunc(in.Nets, func(n netip.Prefix) bool { return n.Contains(a) })
		})
		if i < 0 {
			return fmt.Errorf("this computer has no address on the devices' network on %s", in.Lan)
		}
		r, err := newDevReader(in.own[i], takes[in.LUID], w.give)
		if err != nil {
			return err
		}
		if w.readers == nil {
			w.readers = map[uint64]*devReader{}
		}
		w.readers[in.LUID] = r
	}
	return nil
}

// unreadLocked stops the readers. The firewall rule goes with the rest
// of what is recorded (cleanupForwarding). w.fwMu is held.
func (w *win) unreadLocked() {
	w.closeReadersLocked()
	w.fwRules = nil
}

func (w *win) closeReadersLocked() {
	for luid, r := range w.readers {
		r.close()
		delete(w.readers, luid)
	}
}
