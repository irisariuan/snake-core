//go:build linux

package platform

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"
)

// OpenFD makes a System from the file descriptor of a virtual interface
// the host created (Android: what VpnService.Builder.establish returned,
// detached). The System's device owns the descriptor and closes it.
func OpenFD(fd int, h Host) (System, error) {
	dev, name, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("virtual interface: %w", err)
	}
	return NewHosted(dev, name, h), nil
}
