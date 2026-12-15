//go:build !openvpn3

// Package ovpn runs OpenVPN tunnels with the OpenVPN 3 library. This
// file stands in when the program is built without it (no build tag
// "openvpn3"): pure Go builds and cross-compiles keep working, and an
// OpenVPN tunnel reports that this build cannot run it.
package ovpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Available reports whether this build can run OpenVPN tunnels.
const Available = false

type Options struct {
	Username, Password string
	Protect            func(fd int, remote netip.Addr) error
	Logf               func(format string, args ...any)
}

type Tunnel struct{}

type Stats struct {
	Connected time.Time
	Rx, Tx    uint64
}

var errMissing = errors.New("this build of the helper has no OpenVPN support")

func Open(ctx context.Context, profile string, o Options) (*Tunnel, error) { return nil, errMissing }

func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errMissing
}
func (t *Tunnel) Has(dst netip.Addr) bool { return false }
func (t *Tunnel) DNS() []netip.Addr       { return nil }
func (t *Tunnel) Endpoints() []netip.Addr { return nil }
func (t *Tunnel) Routes() []netip.Prefix  { return nil }
func (t *Tunnel) Stats() Stats            { return Stats{} }
func (t *Tunnel) Close()                  {}
func (t *Tunnel) Reconnect()              {}
func (t *Tunnel) Pause()                  {}
func (t *Tunnel) Resume()                 {}
