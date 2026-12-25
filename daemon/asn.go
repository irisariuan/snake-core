package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/asn"
	"github.com/irisariuan/snake-core/shared/decide"
)

// The address lists behind asn: rules. RIPEstat, a public service of
// RIPE NCC, says which ranges a network announces; the router asks it
// too. The lists are kept beside the configuration, so a rule works from
// the start with the last known list, and are asked for again each day.
// Until a rule's first list is there the rule does nothing, and Status
// says so (Unsupported).

const (
	// asnURL is RIPEstat's list of the ranges a network announces.
	asnURL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d&sourceapp=snake-client"
	// asnEvery is how old a list gets before it is asked for again,
	// asnLook how often their age is looked at.
	asnEvery = 24 * time.Hour
	asnLook  = time.Hour
	// asnWait bounds one download.
	asnWait = time.Minute
)

// asnRetry is the wait after a first failed download; it doubles with
// each one that follows, up to asnLook.
var asnRetry = 15 * time.Second

// asnLists holds the lists in use.
type asnLists struct {
	dir string // where they are kept; "": nowhere, there are none
	// kick has WatchASN look now.
	kick chan struct{}
	// url replaces asnURL (tests).
	url string

	mu  sync.Mutex
	all map[int]*asnList
}

type asnList struct {
	set *decide.Prefixes // nil: not known yet
	// next is when to look at the list again (wall clock: a sleeping
	// computer's lists age too); wait and problem are of failed tries.
	next    time.Time
	wait    time.Duration
	problem string
	// unreached: the last try did not get an answer from RIPEstat.
	unreached bool
}

func asnDir(configPath string) string { return filepath.Join(filepath.Dir(configPath), "asn") }

func (l *asnLists) cache() *asn.Cache { return &asn.Cache{Dir: l.dir, MaxAge: asnEvery} }

// getLocked is the entry for network n. A list not known yet is read
// from the disk: another daemon may have put it there. l.mu is held.
func (l *asnLists) getLocked(n int) *asnList {
	a := l.all[n]
	if a == nil {
		if l.all == nil {
			l.all = map[int]*asnList{}
		}
		a = &asnList{}
		l.all[n] = a
	}
	if a.set == nil && l.dir != "" {
		a.set = parsePrefixes(l.cache().Cached(n))
	}
	return a
}

// prefixes implements decide.ASNPrefixes.
func (l *asnLists) prefixes(n int) *decide.Prefixes {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.getLocked(n).set
}

// parsePrefixes is the set of a list, nil for none. The list is on the disk by
// then, so one that it fails with counts as none, now and at the next start.
func parsePrefixes(list []string) (set *decide.Prefixes) {
	defer func() {
		if recover() != nil {
			set = nil
		}
	}()
	all := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			all = append(all, p)
		}
	}
	return newPrefixes(all)
}

var newPrefixes = decide.NewPrefixes // replaced in tests

// problems says why lists that rules wait for could not be downloaded.
func (l *asnLists) problems(nums []int) (out []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, n := range nums {
		if a := l.all[n]; a != nil && a.set == nil && a.problem != "" {
			out = append(out, "the address list of asn:"+strconv.Itoa(n)+" could not be downloaded: "+a.problem)
		}
	}
	return out
}

// due reports whether network n's list is to be downloaded now.
func (l *asnLists) due(n int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.getLocked(n)
	if now.Before(a.next) {
		return false
	}
	if a.set != nil && !l.cache().Stale(n) {
		a.next = now.Add(asnLook)
		return false
	}
	return true
}

// again has downloads that did not reach RIPEstat tried now: the network
// is another one. What RIPEstat refused keeps its wait.
func (l *asnLists) again() {
	l.mu.Lock()
	for _, a := range l.all {
		if a.unreached {
			a.next, a.wait = time.Time{}, 0
		}
	}
	l.mu.Unlock()
	l.look()
}

// look has WatchASN look at the lists now.
func (l *asnLists) look() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// download gets the list of network n through cl and reports whether it
// did. The error is only given when it is another than the last time.
func (l *asnLists) download(n int, cl *http.Client) (ok bool, problem error) {
	c := l.cache()
	c.Client, c.URL = cl, asnURL
	if l.url != "" {
		c.URL = l.url
	}
	// Which networks the rules name is nobody else's business.
	set, err := func() (set *decide.Prefixes, err error) {
		// A mistake is this list's alone, and it waits like after others.
		defer func() {
			if recover() != nil {
				err = fmt.Errorf("%w (%s)", ErrMistake, Panicked())
			}
		}()
		if err := os.MkdirAll(l.dir, 0o700); err != nil {
			return nil, err
		}
		list, err := c.Prefixes(n, true)
		if err != nil {
			return nil, err
		}
		if set = parsePrefixes(list); set == nil {
			return nil, errors.New("no usable range in it")
		}
		return set, nil
	}()
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.getLocked(n)
	now := time.Now().Round(0)
	if err != nil {
		a.wait = min(max(2*a.wait, asnRetry), asnLook)
		var ue *url.Error
		a.next, a.unreached = now.Add(a.wait), errors.As(err, &ue)
		if a.problem == err.Error() {
			return false, nil // said already
		}
		a.problem = err.Error()
		return false, err
	}
	// The next look: kept in memory too, as the file may not have been
	// written.
	a.set, a.next, a.wait, a.problem, a.unreached = set, now.Add(asnEvery), 0, "", false
	return true, nil
}

// WatchASN keeps the address lists of the asn: rules up to date until ctx
// ends.
func (d *Daemon) WatchASN(ctx context.Context) {
	cl := d.asnClient(ctx)
	for {
		d.refreshASN(ctx, cl)
		t := time.NewTimer(d.asn.wait(d.asnNumbers()))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-d.asn.kick:
			t.Stop()
		}
	}
}

// wait is how long until one of the lists is to be looked at.
func (l *asnLists) wait(nums []int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := asnLook
	for _, n := range nums {
		if a := l.all[n]; a != nil {
			w = min(w, time.Until(a.next))
		}
	}
	return max(w, time.Second)
}

// asnNumbers are the networks the configuration's rules name; none while
// there is no network to ask through.
func (d *Daemon) asnNumbers() []int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.offline {
		return nil
	}
	return d.eng.Rules().ASNs
}

// refreshASN downloads the lists that are missing or old and puts each to
// use.
func (d *Daemon) refreshASN(ctx context.Context, cl *http.Client) {
	for _, n := range d.asnNumbers() {
		if ctx.Err() != nil {
			return
		}
		if !d.asn.due(n, time.Now().Round(0)) {
			continue
		}
		if ok, err := d.asn.download(n, cl); !ok {
			if err != nil && ctx.Err() == nil {
				d.logf("address list of asn:%d: %v", n, err)
			}
			continue
		}
		if d.useASN() == nil {
			d.logf("address list of asn:%d: %d ranges", n, d.asn.prefixes(n).Len())
		}
	}
}

// useASN puts the lists there are now to use. With a mistake the rules
// before go on.
func (d *Daemon) useASN() (err error) {
	defer caught(d.logf, "using an address list", &err)
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.eng.Set(compile(d.cfg, d.asn.prefixes), d.liveLocked())
	}
	return nil
}

// asnClient downloads over connections that go where the policies send
// them (engine.DialOwn) and end with ctx.
func (d *Daemon) asnClient(ctx context.Context) *http.Client {
	return &http.Client{
		Timeout: asnWait,
		Transport: &http.Transport{
			DisableKeepAlives: true, // one question a day
			DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				pn, err := strconv.ParseUint(port, 10, 16)
				if err != nil {
					return nil, err
				}
				server, err := d.ownResolver()
				if err != nil {
					return nil, err
				}
				c, err := d.eng.DialOwn(dctx, server, host, uint16(pn))
				if err != nil {
					return nil, err
				}
				return &endingConn{c, context.AfterFunc(ctx, func() { c.Close() })}, nil
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 3 {
				return fmt.Errorf("sent on to %s", req.URL.Host)
			}
			return nil
		},
	}
}

// ownResolver is the resolver to ask for a lookup of the helper's own.
//
// The system is never left to look the name up: its lookups, and those of
// a stub on this computer (systemd-resolved, dnsmasq), can be bound to the
// real interface and leave past the capture.
func (d *Daemon) ownResolver() (netip.AddrPort, error) {
	if server, ok := d.serverResolver(); ok {
		return server, nil
	}
	if rs, ok := d.sys.(platform.ResolverSource); ok {
		// A link-local one, which the apps' lookups go to as well.
		for _, a := range rs.Resolvers() {
			if a = a.Unmap(); a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() {
				return netip.AddrPortFrom(a, 53), nil
			}
		}
	}
	return netip.AddrPort{}, errors.New("this network has no DNS server that Snake can ask")
}

// endingConn is a connection that something else may close; stop ends
// that.
type endingConn struct {
	net.Conn
	stop func() bool
}

func (c *endingConn) Close() error {
	c.stop()
	return c.Conn.Close()
}
