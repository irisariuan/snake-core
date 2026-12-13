//go:build openvpn3 && !windows && !ovpnextern

package ovpn

import (
	"errors"
	"io"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// On Unix systems the library takes a file handle that carries IP
// packets: one end of a datagram socket pair. The other end is pumped
// into the network stack.

// newPipe returns this side's end and the library's end.
func newPipe() (io.Closer, int, error) {
	// Datagrams keep packet boundaries.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, -1, err
	}
	for _, fd := range fds {
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20)
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	}
	unix.SetNonblock(fds[0], true)
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	return os.NewFile(uintptr(fds[0]), "ovpn-tun"), fds[1], nil
}

func (t *Tunnel) startPumps(dev tun.Device, pipe io.Closer, mtu int) {
	f := pipe.(*os.File)
	go pumpOut(dev, f, mtu)
	go pumpIn(dev, f, mtu)
}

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
