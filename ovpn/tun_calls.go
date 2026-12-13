//go:build openvpn3 && (windows || ovpnextern)

package ovpn

/*
#include <stdint.h>
#include "bridge.h"
*/
import "C"

import (
	"io"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun"
)

// On Windows there is no file handle that could carry the packets (the
// library's own Windows tunnel code drives a network adapter). Here the
// library is built with its "external tun factory" hook
// (OPENVPN_EXTERNAL_TUN_FACTORY, openvpn/tun/extern) and packets are
// handed over by calls: the library calls snakeOvpnPacket for a packet
// from the server, and pumpCalls gives it the packets the stack sends.
// The build tag ovpnextern selects the same way on other systems, so it
// can be tested there.

func newPipe() (io.Closer, int, error) { return nil, 0, nil }

func (t *Tunnel) startPumps(dev tun.Device, _ io.Closer, mtu int) {
	t.pumps.Add(1)
	go func() {
		defer t.pumps.Done()
		bufs := [][]byte{make([]byte, offset+mtu+64)}
		sizes := []int{0}
		for {
			n, err := dev.Read(bufs, sizes, offset)
			if err != nil {
				return
			}
			if n == 1 && sizes[0] > 0 {
				C.ovpn_tun_inject(t.c, (*C.uint8_t)(unsafe.Pointer(&bufs[0][offset])), C.size_t(sizes[0]))
			}
		}
	}()
}

//export snakeOvpnPacket
func snakeOvpnPacket(h C.uintptr_t, data *C.uint8_t, n C.size_t) {
	t := tunnelOf(h)
	t.mu.RLock()
	dev := t.dev
	t.mu.RUnlock()
	if dev == nil || n == 0 {
		return
	}
	buf := make([]byte, offset+int(n))
	copy(buf[offset:], unsafe.Slice((*byte)(unsafe.Pointer(data)), int(n)))
	dev.Write([][]byte{buf}, offset)
}
