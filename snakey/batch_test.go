package snakey

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// udp4 is a UDP packet over IPv4 with no checksum in the UDP header
// (allowed over IPv4, RFC 768) and a right one in the IP header.
func udp4(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:], src.Port())
	binary.BigEndian.PutUint16(b[22:], dst.Port())
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

// The stack's view moves packets in batches: a read hands over every
// packet that is waiting, whole and in order, and a batch written to it
// reaches the stack's sockets. The caller's buffers stay the caller's.
func TestViewBatches(t *testing.T) {
	local, far := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.1")
	st, err := newStack(tunnel.Params{Addresses: []netip.Prefix{netip.PrefixFrom(local, 32)}, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer st.dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.setSession(ctx.Done())
	v := &view{t: &Tunnel{}, st: st, ctx: ctx}
	var _ tunnel.BatchDevice = v

	// Out of the stack: 40 datagrams of different sizes.
	const count = 40
	u, err := st.net.DialUDPAddrPort(netip.AddrPortFrom(local, 4000), netip.AddrPortFrom(far, 9))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for i := range count {
		p := make([]byte, 10+i*20)
		p[0] = byte(i)
		if _, err := u.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(5 * time.Second); len(st.out) < count; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("only %d of %d packets left the stack", len(st.out), count)
		}
	}
	bufs, sizes := make([][]byte, 16), make([]int, 16)
	for i := range bufs {
		bufs[i] = make([]byte, tunnel.MaxMTU+64)
	}
	seen := 0
	for seen < count {
		n, err := v.ReadBatch(bufs, sizes)
		if err != nil {
			t.Fatal(err)
		}
		if want := min(len(bufs), count-seen); n != want {
			t.Fatalf("a read with %d packets waiting returned %d, want %d", count-seen, n, want)
		}
		for i := range n {
			p := bufs[i][:sizes[i]]
			if len(p) != 28+10+seen*20 || p[28] != byte(seen) {
				t.Fatalf("packet %d: %d bytes, first byte %d", seen, len(p), p[28])
			}
			seen++
		}
	}
	if got := v.t.tx.Load(); got == 0 {
		t.Fatal("sent bytes were not counted")
	}

	// Into the stack: a batch, whose buffers are then overwritten.
	pc, err := st.net.ListenUDPAddrPort(netip.AddrPortFrom(local, 5000))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var batch [][]byte
	for i := range 20 {
		p := make([]byte, 5+i*30)
		p[0] = byte(100 + i)
		batch = append(batch, udp4(netip.AddrPortFrom(far, 9), netip.AddrPortFrom(local, 5000), p))
	}
	if err := v.WriteBatch(batch); err != nil {
		t.Fatal(err)
	}
	for _, p := range batch {
		clear(p)
	}
	if _, err := v.Write(udp4(netip.AddrPortFrom(far, 9), netip.AddrPortFrom(local, 5000), []byte{200})); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := range 21 {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		wantLen, wantFirst := 5+i*30, byte(100+i)
		if i == 20 {
			wantLen, wantFirst = 1, 200
		}
		if n != wantLen || buf[0] != wantFirst {
			t.Fatalf("datagram %d: %d bytes, first byte %d", i, n, buf[0])
		}
	}
	if got := v.t.rx.Load(); got == 0 {
		t.Fatal("received bytes were not counted")
	}

	// Two writers at once (the session's packets and an ICMP answer,
	// see tunnel.Pump), and packets that are no IP packets: these are
	// skipped, alone and inside a batch, and the rest arrives.
	const each = 200
	done := make(chan error, 2)
	for w := range 2 {
		go func() {
			for i := range each {
				p := udp4(netip.AddrPortFrom(far, 9), netip.AddrPortFrom(local, 5000), []byte{byte(w), byte(i)})
				if _, err := v.Write(p); err != nil {
					done <- err
					return
				}
				if _, err := v.Write([]byte{0x10, 1, 2, 3}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	next := [2]int{}
	for range 2 * each {
		n, _, err := pc.ReadFrom(buf)
		if err != nil || n != 2 || buf[0] > 1 || int(buf[1]) != next[buf[0]] {
			t.Fatalf("with two writers: %d bytes % x, %v (want next %v)", n, buf[:n], err, next)
		}
		next[buf[0]]++
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	mixed := [][]byte{
		{0x00},
		udp4(netip.AddrPortFrom(far, 9), netip.AddrPortFrom(local, 5000), []byte{7}),
		{0xf5, 0, 0, 0},
		{},
		udp4(netip.AddrPortFrom(far, 9), netip.AddrPortFrom(local, 5000), []byte{8}),
	}
	if err := v.WriteBatch(mixed); err != nil {
		t.Fatalf("a batch with packets that are no IP packets: %v", err)
	}
	for _, want := range []byte{7, 8} {
		if n, _, err := pc.ReadFrom(buf); err != nil || n != 1 || buf[0] != want {
			t.Fatalf("after a mixed batch: %d bytes, first %d, %v", n, buf[0], err)
		}
	}
	if err := v.WriteBatch([][]byte{{0x00}}); err != nil {
		t.Fatal(err)
	}

	// A read with nothing waiting ends with the session.
	cancel()
	if _, err := v.ReadBatch(bufs, sizes); err != io.EOF {
		t.Fatalf("read after the session ended: %v", err)
	}
}

// A tunnel that loses its session or is closed in the middle of uploads
// neither hangs nor loses the stack: the uploads carry on over the next
// session, and Close returns.
func TestDropAndCloseDuringUploads(t *testing.T) {
	for _, via := range []string{"mamba", "cobra", "quic", "ws"} {
		t.Run(via, func(t *testing.T) {
			t.Parallel()
			s := startServer(t)
			c, err := Import(s.Invite, "macbook")
			if err != nil {
				t.Fatal(err)
			}
			c.Transports = []string{via}
			s.admit(t, c)
			tun := open(t, c)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			var echoed atomic.Int64
			for range 3 {
				conn, err := tun.DialContext(ctx, "tcp", netip.AddrPortFrom(gateway, 7).String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				go func() {
					buf := make([]byte, 32<<10)
					for {
						if _, err := conn.Write(buf); err != nil {
							return
						}
					}
				}()
				go func() {
					buf := make([]byte, 32<<10)
					for {
						n, err := conn.Read(buf)
						echoed.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
			}
			more := func(what string) {
				t.Helper()
				start := echoed.Load()
				for end := time.Now().Add(30 * time.Second); echoed.Load() < start+1<<20; time.Sleep(5 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("%s: the uploads stand still", what)
					}
				}
			}
			more("at the start")
			s.Kick()
			more("after the server dropped the session")
			closed := make(chan struct{})
			go func() { tun.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(15 * time.Second):
				t.Fatal("Close hangs")
			}
		})
	}
}
