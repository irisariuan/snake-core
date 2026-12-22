//go:build !darwin || ios

package platform

import (
	"errors"
	"net/netip"

	"github.com/irisariuan/snake-core/config"
)

// OpenFlows: only macOS has Apple's transparent proxy.
func OpenFlows(func(src netip.AddrPort) config.App) (System, error) {
	return nil, errors.New("only macOS has Apple's network extension")
}
