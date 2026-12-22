package flows

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// A program's UDP socket may talk to many addresses, and the extension
// gets it as one flow. The engine decides per far address, as it does
// for packets, so the flow is taken apart here into one conversation for
// each.

// conversationsMax per flow: a program that talks to more at once (a
// scan) has its further datagrams dropped.
const conversationsMax = 4096

// queueMax is how many datagrams wait for the engine per conversation.
const queueMax = 256

// appendDatagram adds one datagram to b: two bytes length of the
// payload, one byte 4 or 6, the address (4 or 16 bytes), two bytes port,
// the payload. Numbers are big-endian.
func appendDatagram(b []byte, a netip.AddrPort, p []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
	ip := a.Addr().Unmap()
	if ip.Is4() {
		b = append(b, 4)
	} else {
		b = append(b, 6)
	}
	b = append(b, ip.WithZone("").AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, a.Port())
	return append(b, p...)
}

// readDatagram reads one datagram; the payload is new.
func readDatagram(r *bufio.Reader) (netip.AddrPort, []byte, error) {
	var h [18]byte
	if _, err := io.ReadFull(r, h[:3]); err != nil {
		return netip.AddrPort{}, nil, err
	}
	n := binary.BigEndian.Uint16(h[:2])
	var ip netip.Addr
	switch h[2] {
	case 4:
		if _, err := io.ReadFull(r, h[:6]); err != nil {
			return netip.AddrPort{}, nil, err
		}
		ip = netip.AddrFrom4([4]byte(h[:4]))
		copy(h[16:], h[4:6])
	case 6:
		if _, err := io.ReadFull(r, h[:18]); err != nil {
			return netip.AddrPort{}, nil, err
		}
		ip = netip.AddrFrom16([16]byte(h[:16])).Unmap()
	default:
		return netip.AddrPort{}, nil, errors.New("not a datagram")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(h[16:])), p, err
}

// udpFlow is one socket of a program.
type udpFlow struct {
	c net.Conn

	wmu  sync.Mutex
	wbuf []byte

	mu    sync.Mutex
	convs map[netip.AddrPort]*conversation
}

func (s *Server) serveUDP(h Handler, src netip.AddrPort, c net.Conn, r *bufio.Reader) {
	f := &udpFlow{c: c, convs: map[netip.AddrPort]*conversation{}}
	var wg sync.WaitGroup
	for {
		dst, p, err := readDatagram(r)
		if err != nil {
			break
		}
		if a := dst.Addr(); a.IsMulticast() || a.IsLinkLocalUnicast() {
			// These need the interface the program means, which is not
			// told here. A flow that starts with one was passed.
			continue
		}
		v, isNew := f.conversation(dst)
		if v == nil {
			continue
		}
		v.put(p)
		if isNew {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer v.Close()
				h.UDP(src, dst, v)
			}()
		}
	}
	f.end()
	c.Close()
	// The engine asks for the flow's program until its last conversation
	// has ended.
	wg.Wait()
}

func (f *udpFlow) conversation(dst netip.AddrPort) (v *conversation, isNew bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v = f.convs[dst]; v != nil {
		return v, false
	}
	if len(f.convs) >= conversationsMax {
		return nil, false
	}
	v = &conversation{f: f, dst: dst, in: make(chan []byte, queueMax), done: make(chan struct{}), wake: make(chan struct{})}
	f.convs[dst] = v
	return v, true
}

func (f *udpFlow) end() {
	f.mu.Lock()
	all := f.convs
	f.convs = map[netip.AddrPort]*conversation{}
	f.mu.Unlock()
	for _, v := range all {
		v.Close()
	}
}

// send gives the program a datagram from a.
func (f *udpFlow) send(a netip.AddrPort, p []byte) error {
	if len(p) > 0xffff {
		return errors.New("message too long")
	}
	f.wmu.Lock()
	defer f.wmu.Unlock()
	f.wbuf = appendDatagram(f.wbuf[:0], a, p)
	f.c.SetWriteDeadline(time.Now().Add(writeWait))
	if _, err := f.c.Write(f.wbuf); err != nil {
		// Part of it may have gone: what follows would not be understood.
		f.c.Close()
		return err
	}
	return nil
}

// conversation is a program's datagrams with one far address, as the
// net.Conn the engine reads them from.
type conversation struct {
	f   *udpFlow
	dst netip.AddrPort
	in  chan []byte

	once sync.Once
	done chan struct{}

	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{} // closed and replaced when the deadline changes
}

// put queues a datagram; a full queue drops it, as a full socket does.
func (v *conversation) put(p []byte) {
	select {
	case v.in <- p:
	default:
	}
}

func (v *conversation) Read(p []byte) (int, error) {
	for {
		// What waits is read before a deadline or the end counts.
		select {
		case b := <-v.in:
			return copy(p, b), nil
		default:
		}
		v.mu.Lock()
		deadline, wake := v.deadline, v.wake
		v.mu.Unlock()
		var after <-chan time.Time
		var t *time.Timer
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(left)
			after = t.C
		}
		var got []byte
		var err error
		again := false
		select {
		case got = <-v.in:
		case <-v.done:
			err = net.ErrClosed
		case <-after:
			err = os.ErrDeadlineExceeded
		case <-wake:
			again = true
		}
		if t != nil {
			t.Stop()
		}
		if !again {
			return copy(p, got), err
		}
	}
}

func (v *conversation) Write(p []byte) (int, error) {
	select {
	case <-v.done:
		return 0, net.ErrClosed
	default:
	}
	if err := v.f.send(v.dst, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close ends the conversation; the program's next datagram to the same
// address starts a new one.
func (v *conversation) Close() error {
	v.once.Do(func() {
		close(v.done)
		v.f.mu.Lock()
		if v.f.convs[v.dst] == v {
			delete(v.f.convs, v.dst)
		}
		v.f.mu.Unlock()
	})
	return nil
}

func (v *conversation) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(v.dst) }
func (v *conversation) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(v.dst) }

func (v *conversation) SetDeadline(t time.Time) error { return v.SetReadDeadline(t) }

func (v *conversation) SetReadDeadline(t time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.deadline = t
	close(v.wake)
	v.wake = make(chan struct{})
	return nil
}

func (v *conversation) SetWriteDeadline(time.Time) error { return nil }
