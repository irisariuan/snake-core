//go:build (!darwin && !windows) || ios

package procinfo

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/config"
)

// No lookup on this platform yet.
func find(string, netip.AddrPort, netip.AddrPort) (config.App, bool) { return config.App{}, false }

func byPID(int) (config.App, bool) { return config.App{}, false }
