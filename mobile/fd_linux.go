//go:build linux

package mobile

import "github.com/irisariuan/snake-core/platform"

// Start routes the traffic that arrives on a virtual interface the app
// created (Android: the descriptor of VpnService.Builder.establish,
// detached from its ParcelFileDescriptor). The core owns the descriptor
// from here on and closes it, also when Start fails.
//
// The interface must carry the addresses platform.Addr4 and
// platform.Addr6 and name platform.DNS4 and platform.DNS6 as resolvers
// (see TunSetup).
func (c *Core) Start(tunFd int32) error {
	sys, err := platform.OpenFD(int(tunFd), hostAdapter{c.host, &c.nets})
	if err != nil {
		return err
	}
	return c.start(sys, nil)
}
