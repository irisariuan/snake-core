package daemon

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/irisariuan/snake-core/snakey"
)

// pairings holds the icon pairing in progress (at most one) between the
// join call and the answer call.
var pairings joinStore

type joinStore struct {
	mu sync.Mutex
	j  *snakey.Joining
}

// put keeps j and cancels the pairing it replaces.
func (s *joinStore) put(j *snakey.Joining) {
	s.mu.Lock()
	old := s.j
	s.j = j
	s.mu.Unlock()
	if old != nil {
		old.Cancel()
	}
}

// take hands out the pairing with this id once, or nil.
func (s *joinStore) take(id string) *snakey.Joining {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.j == nil || s.j.ID != id {
		return nil
	}
	j := s.j
	s.j = nil
	return j
}

// pairDialer is an api that must open the pairing connection outside its
// own capture: a running daemon routes everything, on phones the app's
// own sockets included, so its connection to the server would come back
// into the core.
type pairDialer interface {
	pairDial(ctx context.Context, addr string) (net.Conn, error)
}

// pairDial connects to a pairing server through the real network, the
// way the router's API is reached (DialDirect). Names are looked up
// outside the capture too.
func (d *Daemon) pairDial(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err != nil {
		ip, err := d.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		pn, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		ap = netip.AddrPortFrom(ip, uint16(pn))
	}
	return d.sys.DialDirect(ctx, "tcp", ap)
}
