package procinfo

import (
	"net/netip"

	"github.com/irisariuan/snake-core/shared/config"
)

// maxParents bounds the walk up the process tree. It is far above what
// people's programs reach, and keeps a program that starts itself over and
// over from making each lookup slow.
const maxParents = 256

// Find returns the program that owns the connection from src (the
// program's own address and port) to dst. network is "tcp" or "udp".
// ok is false when the owner is not known: the socket is already gone,
// or the platform has no lookup yet.
func Find(network string, src, dst netip.AddrPort) (app config.App, ok bool) {
	return find(network, src, dst)
}

// ByPID returns the running program with a process id (macOS). ok is
// false when it is not known: it has ended, or the platform has no
// lookup.
func ByPID(pid int) (app config.App, ok bool) { return byPID(pid) }
