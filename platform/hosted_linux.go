//go:build linux

package platform

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// OpenFD makes a System from the file descriptor of a virtual interface
// the host created (Android: what VpnService.Builder.establish returned,
// detached). The System's device owns the descriptor and closes it.
//
// When OpenFD fails the descriptor is closed too: while it is open the
// system keeps the interface and its routes (Android: "The network is
// restored automatically when the file descriptor is closed"), so a
// failed start would leave every app's traffic going into an interface
// nobody reads.
func OpenFD(fd int, h Host) (System, error) {
	// The steps of tun.CreateUnmonitoredTUNFromFD that can fail, done
	// here first: while they fail nothing else holds the descriptor, so
	// it is simply closed. (TUNSETOFFLOAD, its one step not repeated
	// here, only runs on interfaces with IFF_VNET_HDR, which Android's
	// VPN interface does not set.)
	if err := precheck(fd); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("virtual interface: %w", err)
	}
	dev, name, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		release(fd)
		return nil, fmt.Errorf("virtual interface: %w", err)
	}
	return NewHosted(dev, name, h), nil
}

func precheck(fd int) error {
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	return unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr)
}

// release lets go of the interface behind fd after
// tun.CreateUnmonitoredTUNFromFD failed although precheck passed (in
// practice never). That function has wrapped fd in an *os.File it does
// not return or close; the file's finalizer closes the number at some
// later garbage collection. /dev/null is put in its place (dup3 closes
// the interface's descriptor in the same step) so the finalizer later
// closes /dev/null. Not race-free: a collection between the failure
// and dup3 may already have closed fd and its number gone to another
// file, which would then become /dev/null. precheck makes this path a
// last resort.
func release(fd int) {
	null, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		// No descriptor to spare: let the finalizer close it now
		// rather than at some later collection.
		runtime.GC()
		return
	}
	unix.Dup3(null, fd, unix.O_CLOEXEC)
	unix.Close(null)
}
