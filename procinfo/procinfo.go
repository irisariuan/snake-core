package procinfo

import (
	"net/netip"

	"github.com/irisariuan/snake-core/config"
)

// Find returns the program that owns the connection from src (the
// program's own address and port) to dst. network is "tcp" or "udp".
// ok is false when the owner is not known: the socket is already gone,
// or the platform has no lookup yet.
func Find(network string, src, dst netip.AddrPort) (app config.App, ok bool) {
	return find(network, src, dst)
}
