package wg

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// A real WireGuard "server" (wireguard-go on its own in-memory stack)
// and the client tunnel talk over an in-memory link.
func TestTunnelCarriesTCPAndUDP(t *testing.T) {
	cpriv, cpub := keypair(t)
	spriv, spub := keypair(t)
	binds := bindtest.NewChannelBinds()

	// Server: 10.9.0.1, serves TCP 80 and UDP 53 on any address it is
	// asked for inside the tunnel.
	sdev, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("fd09::1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(sdev, binds[1], &device.Logger{Verbosef: device.DiscardLogf, Errorf: t.Logf})
	sk, _ := hexKey(spriv)
	ck, _ := hexKey(cpub)
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=10.9.0.2/32\nallowed_ip=fd09::2/128\n", sk, ck)); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ln, err := snet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, strings.NewReader("hello from "+c.LocalAddr().String())) }()
		}
	}()
	ln6, err := snet.ListenTCPAddrPort(netip.MustParseAddrPort("[fd09::1]:80"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln6.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.WriteString(c, "hello v6") }()
		}
	}()
	pc, err := snet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("re:"), buf[:n]...), addr)
		}
	}()

	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.9.0.2/32, fd09::2/128
DNS = 10.9.0.1
MTU = 1420

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:1
`, cpriv, spub)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tun, err := Open(ctx, conf, Options{Bind: binds[0], Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	c, err := tun.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(c)
	c.Close()
	if err != nil || string(got) != "hello from 10.9.0.1:80" {
		t.Fatalf("tcp: %q %v", got, err)
	}

	c, err = tun.DialContext(ctx, "tcp", "[fd09::1]:80")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	got, err = io.ReadAll(c)
	c.Close()
	if err != nil || string(got) != "hello v6" {
		t.Fatalf("tcp6: %q %v", got, err)
	}

	u, err := tun.DialContext(ctx, "udp", "10.9.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(10 * time.Second))
	u.Write([]byte("ping"))
	buf := make([]byte, 64)
	n, err := u.Read(buf)
	if err != nil || string(buf[:n]) != "re:ping" {
		t.Fatalf("udp: %q %v", buf[:n], err)
	}

	st, err := tun.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastHandshake.IsZero() || st.Rx == 0 || st.Tx == 0 {
		t.Fatalf("stats: %+v", st)
	}
	if d := tun.DNS(); len(d) != 1 || d[0].String() != "10.9.0.1" {
		t.Fatalf("dns: %v", d)
	}

	// After a wake-up the keys are thrown away; the next connection
	// makes a new handshake and works.
	before := st.LastHandshake
	time.Sleep(1100 * time.Millisecond) // handshake times have one second steps
	if err := tun.Refresh(); err != nil {
		t.Fatal(err)
	}
	c, err = tun.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatalf("dial after Refresh: %v", err)
	}
	got, _ = io.ReadAll(c)
	c.Close()
	if !strings.HasPrefix(string(got), "hello from") {
		t.Fatalf("after Refresh: %q", got)
	}
	if st, _ = tun.Stats(); !st.LastHandshake.After(before) {
		t.Fatalf("no new handshake after Refresh: %v then %v", before, st.LastHandshake)
	}
}

func TestNoFamily(t *testing.T) {
	priv, _ := keypair(t)
	_, pub := keypair(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:1\n", priv, pub)
	binds := bindtest.NewChannelBinds()
	tun, err := Open(context.Background(), conf, Options{Bind: binds[0]})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if _, err := tun.DialContext(context.Background(), "tcp", "[2001:db8::1]:443"); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("IPv6 through an IPv4-only tunnel: %v", err)
	}
}

func TestUAPI(t *testing.T) {
	priv, _ := keypair(t)
	_, pub := keypair(t)
	_, psk := keypair(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.net:51820\n", priv, pub, psk)
	var asked string
	binds := bindtest.NewChannelBinds()
	tun, err := Open(context.Background(), conf, Options{Bind: binds[0], Resolve: func(_ context.Context, host string) (netip.Addr, error) {
		asked = host
		return netip.MustParseAddr("203.0.113.9"), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if asked != "vpn.example.net" {
		t.Fatalf("resolver asked for %q", asked)
	}
	out, err := UAPI(context.Background(), tun.conf, func(context.Context, string) (netip.Addr, error) {
		return netip.MustParseAddr("203.0.113.9"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"endpoint=203.0.113.9:51820\n", "persistent_keepalive_interval=25\n", "allowed_ip=0.0.0.0/0\n", "allowed_ip=::/0\n", "preshared_key="} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if _, err := Open(context.Background(), "[Interface]\nPrivateKey = x\n", Options{}); err == nil {
		t.Error("bad key accepted")
	}
}

// A tunnel closed in the middle of uploads ends cleanly. The queue
// between the network stack and WireGuard (batched) must keep taking the
// stack's packets while the tunnel closes: if it stopped, the stack's
// Close would wait for a sender that nobody serves.
func TestCloseDuringUploads(t *testing.T) {
	for round := range 12 {
		cpriv, cpub := keypair(t)
		spriv, spub := keypair(t)
		binds := bindtest.NewChannelBinds()
		sdev, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		server := device.NewDevice(sdev, binds[1], &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
		sk, _ := hexKey(spriv)
		ck, _ := hexKey(cpub)
		if err := server.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=10.9.0.2/32\n", sk, ck)); err != nil {
			t.Fatal(err)
		}
		if err := server.Up(); err != nil {
			t.Fatal(err)
		}
		ln, err := snet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:80"))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); io.Copy(io.Discard, c) }()
			}
		}()
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nMTU = 1420\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:1\n", cpriv, spub)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		tun, err := Open(ctx, conf, Options{Bind: manyBind{binds[0]}})
		if err != nil {
			t.Fatal(err)
		}
		var sent atomic.Int64
		for range 4 {
			c, err := tun.DialContext(ctx, "tcp", "10.9.0.1:80")
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Write(buf)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
		for i := 0; sent.Load() < 1<<20 && i < 500; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if sent.Load() < 1<<20 {
			t.Fatalf("round %d: only %d bytes went up", round, sent.Load())
		}
		closed := make(chan struct{})
		go func() { tun.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: Close hangs", round)
		}
		server.Close()
		cancel()
	}
}

// manyBind is a bind that says it sends many packets per call, as the
// sockets of Linux and Android do: Open then puts the queue (batched)
// between the network stack and WireGuard.
type manyBind struct{ conn.Bind }

func (manyBind) BatchSize() int { return batchSize }

// fakeTun is a device that hands out numbered packets as fast as they
// are read, until it is closed.
type fakeTun struct {
	tun.Device
	next   atomic.Uint32
	closed chan struct{}
}

func (f *fakeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	default:
	}
	n := f.next.Add(1)
	p := bufs[0][offset:]
	binary.BigEndian.PutUint32(p, n)
	sizes[0] = 4 + int(n%1000)
	return 1, nil
}

func (f *fakeTun) Close() error { close(f.closed); return nil }

// The queue hands over the stack's packets whole, in order and many per
// read, at the offset the reader asks for; and once it is closed its
// reader gets an error, while the stack is still served to the end.
func TestBatchedReads(t *testing.T) {
	f := &fakeTun{closed: make(chan struct{})}
	b := newBatched(f, 1420)
	bufs, sizes := make([][]byte, batchSize), make([]int, batchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 16+1420+64)
	}
	want, most := uint32(1), 0
	for want < 5000 {
		n, err := b.Read(bufs, sizes, 16)
		if err != nil || n == 0 {
			t.Fatalf("read: n=%d err=%v", n, err)
		}
		most = max(most, n)
		for i := range n {
			if got := binary.BigEndian.Uint32(bufs[i][16:]); got != want || sizes[i] != 4+int(want%1000) {
				t.Fatalf("packet %d: number %d, %d bytes", want, got, sizes[i])
			}
			want++
		}
	}
	if most < 2 {
		t.Fatal("no read returned more than one packet")
	}
	// The queue is full again by now. Close must not wait for a
	// reader, and the device below keeps being read until it ends.
	for end := time.Now().Add(5 * time.Second); len(b.q) < cap(b.q); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the queue did not fill")
		}
	}
	before := f.next.Load()
	b.once.Do(func() { close(b.done) })
	for end := time.Now().Add(5 * time.Second); f.next.Load() < before+1000; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the device was no longer read while closing")
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		done := make(chan error, 1)
		go func() { _, err := b.Read(bufs, sizes, 16); done <- err }()
		select {
		case err := <-done:
			if err != nil {
				return
			}
		case <-deadline:
			t.Fatal("a read after Close hangs")
		}
	}
}
