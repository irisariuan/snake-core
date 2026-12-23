// Package snakey runs a snakey tunnel (github.com/irisariuan/snakey-protocol)
// inside the process, the way package wg runs WireGuard: no interface in
// the system, connections are dialled through an in-memory network stack
// whose packets travel in the snakey session.
package snakey

import "github.com/irisariuan/snake-core/shared/snakeyconf"

// A tunnel's configuration, kept as JSON text in the tunnel's conf field,
// is package snakeyconf's: the router uses the same.
type (
	Conf  = snakeyconf.Conf
	QUIC  = snakeyconf.QUIC
	WS    = snakeyconf.WS
	Mamba = snakeyconf.Mamba
	Krait = snakeyconf.Krait
	Cobra = snakeyconf.Cobra
)

// Parse reads a tunnel's conf text and checks it.
func Parse(conf string) (*Conf, error) { return snakeyconf.Parse(conf) }

// Import turns a server's invite into a tunnel configuration with new keys
// for this device.
func Import(inviteLine, name string) (*Conf, error) { return snakeyconf.Import(inviteLine, name, nil) }

// IsInvite reports whether text looks like a snakey invite.
func IsInvite(text string) bool { return snakeyconf.IsInvite(text) }
