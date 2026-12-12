// Package tag marks an outgoing connection for the router of connected
// mode: with a DSCP value on its packets, or, where the network does not
// carry that value to the router, by telling the router about the
// connection just before it is opened.
package tag

import (
	"context"
	"net/netip"
)

// Mark is what to do to a socket before it connects.
type Mark struct {
	// DSCP is set on the socket's packets when not 0.
	DSCP int
	// Register, when set, is called with the socket's local port after
	// the socket was bound and before it connects: the caller tells the
	// router that this connection belongs to a policy.
	Register func(ctx context.Context, network string, port int, dst netip.AddrPort) error
}

type key struct{}

// With attaches a mark to the context of a dial.
func With(ctx context.Context, m Mark) context.Context { return context.WithValue(ctx, key{}, m) }

// From returns the mark of a dial's context.
func From(ctx context.Context) (Mark, bool) {
	m, ok := ctx.Value(key{}).(Mark)
	return m, ok && (m.DSCP != 0 || m.Register != nil)
}
