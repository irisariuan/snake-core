//go:build openvpn3

// Package ovpn runs an OpenVPN tunnel inside the process with the
// OpenVPN 3 client library (C++, used under the Mozilla Public License
// 2.0), the way package wg runs WireGuard: no interface in the system,
// connections are dialled through an in-memory network stack.
//
// The library asks its host for a tunnel device and takes any file
// handle that carries IP packets; it gets one end of a socket pair, and
// the other end is pumped into the network stack.
//
// It needs cgo and the library's dependencies, so it is only built with
// the build tag "openvpn3".
//
// Android: build with the tags "openvpn3 ovpnstatic" after
// scripts/build-android-deps.sh has put the dependencies into
// build/android (static libraries per ABI; the C++ runtime is linked in
// too, so the app carries one library file).
package ovpn

/*
#cgo CXXFLAGS: -std=c++20 -I${SRCDIR}/../third_party/openvpn3 -DUSE_TUN_BUILDER -DASIO_STANDALONE -DUSE_ASIO -DUSE_OPENSSL -DHAVE_LZ4 -w
#cgo !ovpnstatic LDFLAGS: -lssl -lcrypto -llz4 -lfmt
#cgo ovpnstatic CXXFLAGS: -DFMT_HEADER_ONLY
#cgo android CXXFLAGS: -I${SRCDIR}/../build/android/include
#cgo android,arm64 CXXFLAGS: -I${SRCDIR}/../build/android/arm64-v8a/include
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/../build/android/arm64-v8a/lib
#cgo android,arm CXXFLAGS: -I${SRCDIR}/../build/android/armeabi-v7a/include
#cgo android,arm LDFLAGS: -L${SRCDIR}/../build/android/armeabi-v7a/lib
#cgo android,amd64 CXXFLAGS: -I${SRCDIR}/../build/android/x86_64/include
#cgo android,amd64 LDFLAGS: -L${SRCDIR}/../build/android/x86_64/lib
#cgo android LDFLAGS: -lssl -lcrypto -llz4 -llog -static-libstdc++
#cgo darwin,!ios LDFLAGS: -framework CoreFoundation -framework IOKit -framework CoreServices -framework SystemConfiguration
#cgo ios CXXFLAGS: -I${SRCDIR}/../build/ios-deps/current/include -x objective-c++ -fobjc-arc
#cgo ios LDFLAGS: -L${SRCDIR}/../build/ios-deps/current/lib -lssl -lcrypto -llz4 -framework CoreFoundation -framework SystemConfiguration -framework Security -framework Foundation -framework UIKit
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/cgo"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Available reports whether this build can run OpenVPN tunnels.
const Available = true

// Options adjust how a tunnel is opened.
type Options struct {
	Username, Password string
	// Protect keeps the tunnel's own socket out of the capture (a mark
	// on Linux, a bound interface on macOS). remote is the server.
	Protect func(fd int, remote netip.Addr) error
	Logf    func(format string, args ...any)
}

// Tunnel is a running OpenVPN tunnel.
type Tunnel struct {
	o      Options
	c      *C.ovpn_client
	h      cgo.Handle
	done   chan struct{} // the library's run loop returned
	ready  chan struct{} // closed at the first CONNECTED
	once   sync.Once
	runErr error

	mu        sync.RWMutex
	net       *netstack.Net
	dev       tun.Device
	pipe      *os.File
	addrs     []netip.Addr
	routes    []netip.Prefix
	excludes  []netip.Prefix
	dns       []netip.Addr
	remote    netip.Addr
	fatal     string
	connected time.Time
	up        chan struct{} // closed while connected; replaced when the session drops
}

// Hold is how long a new connection waits for a tunnel that is
// reconnecting before it gives up. While it waits it goes nowhere, so
// nothing slips out beside the tunnel during a reconnect.
const Hold = 10 * time.Second

// Open checks the profile (.ovpn text), connects and waits until the
// server has accepted the client or ctx ends.
func Open(ctx context.Context, profile string, o Options) (*Tunnel, error) {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	t := &Tunnel{o: o, done: make(chan struct{}), ready: make(chan struct{}), up: make(chan struct{})}
	t.h = cgo.NewHandle(t)
	t.c = C.ovpn_new(C.uintptr_t(t.h))
	cp, cu, cw := C.CString(profile), C.CString(o.Username), C.CString(o.Password)
	msg := C.ovpn_prepare(t.c, cp, cu, cw)
	C.free(unsafe.Pointer(cp))
	C.free(unsafe.Pointer(cu))
	C.free(unsafe.Pointer(cw))
	if msg != nil {
		err := errors.New(C.GoString(msg))
		C.free(unsafe.Pointer(msg))
		C.ovpn_free(t.c)
		t.h.Delete()
		return nil, err
	}
	go func() {
		if msg := C.ovpn_run(t.c); msg != nil {
			t.runErr = errors.New(C.GoString(msg))
			C.free(unsafe.Pointer(msg))
		}
		close(t.done)
	}()
	select {
	case <-t.ready:
		return t, nil
	case <-t.done:
		err := t.runErr
		if err == nil {
			err = errors.New(t.lastFatal("the connection ended"))
		}
		t.release()
		return nil, err
	case <-ctx.Done():
		why := t.lastFatal("no answer from the server")
		t.Close()
		return nil, fmt.Errorf("%s: %w", why, ctx.Err())
	}
}

func (t *Tunnel) lastFatal(otherwise string) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.fatal != "" {
		return t.fatal
	}
	return otherwise
}

// Close disconnects and frees the tunnel.
func (t *Tunnel) Close() {
	C.ovpn_stop(t.c)
	<-t.done
	t.release()
}

func (t *Tunnel) release() {
	t.mu.Lock()
	t.dropStack()
	t.mu.Unlock()
	C.ovpn_free(t.c)
	t.h.Delete()
}

// dropStack closes the network stack and the pipe of the previous
// session. The caller holds mu.
func (t *Tunnel) dropStack() {
	if t.pipe != nil {
		t.pipe.Close()
		t.pipe = nil
	}
	if t.dev != nil {
		t.dev.Close()
		t.dev = nil
	}
	t.net = nil
}

// DialContext opens a connection through the tunnel. network is tcp,
// tcp4, tcp6, udp, udp4 or udp6; address is an IP address and port.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	stack, err := t.waitUp(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	if !t.Has(ap.Addr()) {
		return nil, fmt.Errorf("dial %s: the tunnel does not carry that address", address)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return stack.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return stack.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return nil, fmt.Errorf("dial %s: unsupported network %s", address, network)
}

// waitUp returns the network stack of the connected session, waiting up
// to Hold for a reconnect to finish.
func (t *Tunnel) waitUp(ctx context.Context) (*netstack.Net, error) {
	deadline := time.NewTimer(Hold)
	defer deadline.Stop()
	for {
		t.mu.RLock()
		stack, up, on := t.net, t.up, !t.connected.IsZero()
		t.mu.RUnlock()
		if on && stack != nil {
			return stack, nil
		}
		select {
		case <-up:
		case <-t.done:
			return nil, errors.New("the tunnel stopped")
		case <-deadline.C:
			return nil, errors.New("the tunnel is reconnecting")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Reconnect drops the session and connects again at once. Used after
// the machine woke up or changed network, instead of waiting for the
// keepalive to notice that the old session is dead.
func (t *Tunnel) Reconnect() {
	t.mu.Lock()
	t.down()
	t.mu.Unlock()
	C.ovpn_reconnect(t.c)
}

// down marks the session as gone. The caller holds mu.
func (t *Tunnel) down() {
	if !t.connected.IsZero() {
		t.connected = time.Time{}
		t.up = make(chan struct{})
	}
}

// Has reports whether the tunnel can carry traffic to dst: it has a
// local address of that family. (Which destinations use the tunnel is
// the policies' choice, not the server's pushed routes.)
func (t *Tunnel) Has(dst netip.Addr) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v4 := dst.Unmap().Is4()
	for _, a := range t.addrs {
		if a.Unmap().Is4() == v4 {
			return true
		}
	}
	return false
}

// DNS lists the resolvers the server pushed.
func (t *Tunnel) DNS() []netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]netip.Addr(nil), t.dns...)
}

// Endpoints lists the server address in use.
func (t *Tunnel) Endpoints() []netip.Addr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.remote.IsValid() {
		return []netip.Addr{t.remote}
	}
	return nil
}

// Routes lists the networks the server asked to be sent through the tunnel.
func (t *Tunnel) Routes() []netip.Prefix {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]netip.Prefix(nil), t.routes...)
}

// Stats are a tunnel's counters.
type Stats struct {
	Connected time.Time // zero: not connected now
	Rx, Tx    uint64
}

func (t *Tunnel) Stats() Stats {
	var in, out C.uint64_t
	C.ovpn_stats(t.c, &in, &out)
	t.mu.RLock()
	defer t.mu.RUnlock()
	return Stats{Connected: t.connected, Rx: uint64(in), Tx: uint64(out)}
}

// establish builds the network stack the server's settings describe
// and returns the library's end of the socket pair (the library closes it).
func (t *Tunnel) establish(spec string) (int, error) {
	var addrs, dns []netip.Addr
	var routes, excludes []netip.Prefix
	remote := netip.Addr{}
	mtu := 1500
	for _, line := range strings.Split(spec, "\n") {
		key, val, _ := strings.Cut(line, " ")
		switch key {
		case "address":
			if p, err := netip.ParsePrefix(val); err == nil {
				addrs = append(addrs, p.Addr())
			}
		case "dns":
			if a, err := netip.ParseAddr(val); err == nil {
				dns = append(dns, a)
			}
		case "route":
			if p, err := netip.ParsePrefix(val); err == nil {
				routes = append(routes, p.Masked())
			}
		case "exclude":
			if p, err := netip.ParsePrefix(val); err == nil {
				excludes = append(excludes, p.Masked())
			}
		case "remote":
			if a, err := netip.ParseAddr(val); err == nil {
				remote = a
			}
		case "mtu":
			if n, err := strconv.Atoi(val); err == nil && n >= 576 && n <= 65535 {
				mtu = n
			}
		}
	}
	if len(addrs) == 0 {
		return -1, errors.New("the server gave no address")
	}
	dev, stack, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return -1, err
	}
	// Datagrams keep packet boundaries.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		dev.Close()
		return -1, err
	}
	for _, fd := range fds {
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20)
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	}
	unix.SetNonblock(fds[0], true)
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	pipe := os.NewFile(uintptr(fds[0]), "ovpn-tun")

	t.mu.Lock()
	t.dropStack()
	t.dev, t.net, t.pipe = dev, stack, pipe
	t.addrs, t.dns, t.routes, t.excludes, t.remote = addrs, dns, routes, excludes, remote
	t.mu.Unlock()

	go pumpOut(dev, pipe, mtu)
	go pumpIn(dev, pipe, mtu)
	return fds[1], nil
}

// The wireguard-go device interface wants room in front of a packet.
const offset = 16

// On Apple systems the library speaks to its tunnel device as to a utun:
// every packet has four bytes in front, the address family in network
// byte order (openvpn3 cliopt.hpp sets tun_prefix for Mac and iPhone;
// tunio.hpp adds and strips it). Elsewhere packets are bare.
var prefix = func() int {
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return 4
	}
	return 0
}()

// pumpOut: packets the stack sends go to the library.
func pumpOut(dev tun.Device, pipe *os.File, mtu int) {
	bufs := [][]byte{make([]byte, offset+mtu+64)}
	sizes := []int{0}
	for {
		n, err := dev.Read(bufs, sizes, offset)
		if err != nil {
			return
		}
		if n == 1 && sizes[0] > 0 {
			pkt := bufs[0][offset-prefix : offset+sizes[0]]
			if prefix == 4 {
				family := byte(unix.AF_INET)
				if pkt[4]>>4 == 6 {
					family = byte(unix.AF_INET6)
				}
				pkt[0], pkt[1], pkt[2], pkt[3] = 0, 0, 0, family
			}
			if _, err := pipe.Write(pkt); err != nil && errors.Is(err, os.ErrClosed) {
				return
			}
		}
	}
}

// pumpIn: packets from the server go into the stack.
func pumpIn(dev tun.Device, pipe *os.File, mtu int) {
	buf := make([]byte, offset+mtu+64)
	for {
		n, err := pipe.Read(buf[offset-prefix:])
		if err != nil {
			return
		}
		if n > prefix {
			if _, err := dev.Write([][]byte{buf[:offset-prefix+n]}, offset); err != nil {
				return
			}
		}
	}
}

func tunnelOf(h C.uintptr_t) *Tunnel { return cgo.Handle(h).Value().(*Tunnel) }

//export snakeOvpnEstablish
func snakeOvpnEstablish(h C.uintptr_t, spec *C.char) C.int {
	t := tunnelOf(h)
	fd, err := t.establish(C.GoString(spec))
	if err != nil {
		t.o.Logf("tunnel device: %v", err)
		return -1
	}
	return C.int(fd)
}

//export snakeOvpnProtect
func snakeOvpnProtect(h C.uintptr_t, fd C.int, remote *C.char, ipv6 C.int) C.int {
	t := tunnelOf(h)
	addr, _ := netip.ParseAddr(C.GoString(remote))
	t.mu.Lock()
	if addr.IsValid() {
		t.remote = addr
	}
	t.mu.Unlock()
	if t.o.Protect == nil {
		return 1
	}
	if err := t.o.Protect(int(fd), addr); err != nil {
		t.o.Logf("protect socket: %v", err)
		return 0
	}
	return 1
}

//export snakeOvpnEvent
func snakeOvpnEvent(h C.uintptr_t, isErr, fatal C.int, name, info *C.char) {
	t := tunnelOf(h)
	n, i := C.GoString(name), C.GoString(info)
	t.o.Logf("event %s %s", n, i)
	t.mu.Lock()
	switch {
	case n == "CONNECTED":
		if t.connected.IsZero() {
			t.connected = time.Now()
			close(t.up)
		}
		t.fatal = ""
	case n == "DISCONNECTED" || n == "RECONNECTING":
		t.down()
	}
	if isErr != 0 {
		t.fatal = strings.TrimSpace(strings.ToLower(strings.ReplaceAll(n, "_", " ")) + ": " + i)
		t.fatal = strings.TrimSuffix(t.fatal, ":")
	}
	t.mu.Unlock()
	if n == "CONNECTED" {
		t.once.Do(func() { close(t.ready) })
	}
}

//export snakeOvpnLog
func snakeOvpnLog(h C.uintptr_t, text *C.char) {
	tunnelOf(h).o.Logf("%s", strings.TrimRight(C.GoString(text), "\n"))
}
