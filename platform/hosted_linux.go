//go:build linux

package platform

import (
	"fmt"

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
	// The first step of tun.CreateUnmonitoredTUNFromFD, done here: when
	// it fails nothing else holds the descriptor yet.
	if err := unix.SetNonblock(fd, true); err != nil {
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

// release lets go of the interface behind fd after
// tun.CreateUnmonitoredTUNFromFD failed. Past its first step that
// function has wrapped fd in an *os.File it does not return or close:
// the file's finalizer closes the number at some later garbage
// collection, perhaps after the number was given to another file.
// Closing fd here would race that, so /dev/null is put in its place
// instead (dup3 closes the interface's descriptor in the same step) and
// the finalizer later closes /dev/null.
func release(fd int) {
	null, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		// Left to the finalizer.
		return
	}
	unix.Dup3(null, fd, unix.O_CLOEXEC)
	unix.Close(null)
}
