package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
)

// pairJoinWait bounds one join call (all of the server's addresses
// together): below the apps' 30 s timeout.
const pairJoinWait = 25 * time.Second

// pairForget is how long an unanswered pairing is kept, at most as long
// as the server waits: icons to compare, and icons to enter.
var (
	pairForget      = 5 * time.Minute
	pairForgetEnter = snakeypair.MaxWait
)

// pairAddrWait caps one address when a name has more to try.
var pairAddrWait = 4 * time.Second

// pairings holds the icon pairing in progress (at most one) between the
// join call and the answer call.
var pairings joinStore

type joinStore struct {
	mu sync.Mutex
	j  *snakeypair.Joining
}

// put keeps j, cancels the pairing it replaces, and drops j (closing its
// connection) if nobody answers in time.
func (s *joinStore) put(j *snakeypair.Joining) {
	s.mu.Lock()
	old := s.j
	s.j = j
	s.mu.Unlock()
	if old != nil {
		old.Cancel()
	}
	forget := pairForget
	if j.Enter {
		forget = pairForgetEnter
	}
	time.AfterFunc(forget, func() {
		if left := s.take(j.ID); left != nil {
			left.Cancel()
		}
	})
}

// take hands out the pairing with this id once, or nil.
func (s *joinStore) take(id string) *snakeypair.Joining {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.j == nil || s.j.ID != id {
		return nil
	}
	j := s.j
	s.j = nil
	return j
}

// What reaches the local network by itself; tests put stand-ins here.
var (
	findNearby    = snakeypair.FindNearby
	findComputers = snakeypair.FindComputers
	plainDial     = new(net.Dialer).DialContext
)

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
		return plainDial(ctx, "tcp", addr)
	}
	return dialEach(ctx, ips, uint16(pn), d.sys.DialDirect)
}

// dialEach tries the addresses IPv4 first, like pickAddr: a dead IPv6
// route must not use up the whole wait. Every address but the last gets
// a share of the time.
func dialEach(ctx context.Context, ips []netip.Addr, port uint16, dial func(context.Context, string, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	ips = slices.Clone(ips)
	sort.SliceStable(ips, func(a, b int) bool { return ips[a].Unmap().Is4() && !ips[b].Unmap().Is4() })
	last := errors.New("no address to dial")
	for i, ip := range ips {
		try, cancel := ctx, context.CancelFunc(func() {})
		if i < len(ips)-1 {
			try, cancel = context.WithTimeout(ctx, pairAddrWait)
		}
		c, err := dial(try, "tcp", netip.AddrPortFrom(ip.Unmap(), port))
		cancel()
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}
