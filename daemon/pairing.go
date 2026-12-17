package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/snakey"
)

// pairJoinWait bounds one join call (all of the server's addresses
// together): below the apps' 30 s timeout.
const pairJoinWait = 25 * time.Second

// pairForget is how long an unanswered pairing is kept: the server gives
// up after 5 minutes too (snakey-protocol pairConfirm).
var pairForget = 5 * time.Minute

// pairings holds the icon pairing in progress (at most one) between the
// join call and the answer call.
var pairings joinStore

type joinStore struct {
	mu sync.Mutex
	j  *snakey.Joining
}

// put keeps j, cancels the pairing it replaces, and drops j (closing its
// connection) if nobody answers in time.
func (s *joinStore) put(j *snakey.Joining) {
	s.mu.Lock()
	old := s.j
	s.j = j
	s.mu.Unlock()
	if old != nil {
		old.Cancel()
	}
	time.AfterFunc(pairForget, func() {
		if left := s.take(j.ID); left != nil {
			left.Cancel()
		}
	})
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
// outside the capture too, trying every address; a name that resolver
// does not know (a .local name, a hosts file entry) is dialled the plain
// way, as without routing.
func (d *Daemon) pairDial(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return d.sys.DialDirect(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), uint16(pn)))
	}
	var ips []netip.Addr
	if !strings.HasSuffix(strings.TrimSuffix(strings.ToLower(host), "."), ".local") {
		ips, _ = d.directResolver().LookupNetIP(ctx, "ip", host)
	}
	if len(ips) == 0 {
		var plain net.Dialer
		return plain.DialContext(ctx, "tcp", addr)
	}
	last := errors.New("no address for " + host)
	for _, ip := range ips {
		c, err := d.sys.DialDirect(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), uint16(pn)))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}
