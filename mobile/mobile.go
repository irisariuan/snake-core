// Package mobile is the core as a library inside a phone app, in a form
// `gomobile bind` can hand to Kotlin and Swift: only strings, numbers,
// byte slices and interfaces cross the border.
//
// The app owns everything the operating system gives only to apps: the
// virtual interface (Android: VpnService), the lookup of the app behind
// a connection, the state of the real network. It tells the core
// through Host. The core routes, runs the tunnels, and answers the same
// local API as the desktop helper (Call), whether it is routing or not.
package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
)

// Host is implemented by the app.
type Host interface {
	// Protect keeps a socket that is not connected yet out of the
	// virtual interface (Android: VpnService.protect). false: it could
	// not, and the socket is not used.
	Protect(fd int32) bool
	// App returns the id of the app that owns a connection (Android:
	// the package name), "" when it is not known. After the id may come
	// a tab and the full path of the app's file (Android: its base
	// APK), which app rules by file location match. protocol is 6 (TCP)
	// or 17 (UDP); the source is the app's side.
	App(protocol int32, srcIP string, srcPort int32, dstIP string, dstPort int32) string
	// Gateway is the address of the real network's IPv4 router, ""
	// when there is none.
	Gateway() string
	// Resolvers are the addresses of the real network's resolvers,
	// separated by commas.
	Resolvers() string
	// Log receives one line of the core's log.
	Log(line string)
}

// Response is the answer to a Call.
type Response struct {
	Status int    // HTTP status
	Body   []byte // JSON
}

// Core is the core inside the app.
type Core struct {
	path string
	host Host
	off  *daemon.Offline
	log  *daemon.Log
	nets atomic.Pointer[[]netip.Prefix] // SetNetworks
	free atomic.Bool                    // SetMetered(false)
	zone atomic.Pointer[time.Location]  // SetZone
	sync *daemon.DeviceSync             // nil: not on this system

	mu   sync.Mutex
	d    *daemon.Daemon
	stop context.CancelFunc
}

// Open prepares the core. dir is a folder only the app can read: the
// configuration (it holds tunnel keys) is kept there as client.json.
func Open(dir string, host Host) (*Core, error) {
	if host == nil {
		return nil, errors.New("no host")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "client.json")
	log := daemon.NewLog(func(format string, args ...any) { host.Log(strings.TrimRight(fmt.Sprintf(format, args...), "\n")) })
	off, err := daemon.NewOffline(path, log)
	if err != nil {
		return nil, err
	}
	c := &Core{path: path, host: host, off: off, log: log}
	if daemon.SyncsDevices() {
		c.sync = daemon.NewDeviceSync(path, log)
		off.Devices = c.sync
		c.sync.Start()
	}
	return c, nil
}

// TunSetup is what the app must give the virtual interface before it
// hands it to Start, as JSON: {"addr4","prefix4","addr6","prefix6",
// "dns4","dns6","mtu"}. All traffic (0.0.0.0/0 and ::/0) is routed into
// the interface; dns4 and dns6 are the resolvers apps are given.
func TunSetup() string {
	b, _ := json.Marshal(map[string]any{
		"addr4": platform.Addr4.Addr().String(), "prefix4": platform.Addr4.Bits(),
		"addr6": platform.Addr6.Addr().String(), "prefix6": platform.Addr6.Bits(),
		"dns4": platform.DNS4.String(), "dns6": platform.DNS6.String(),
		"mtu": platform.MTU,
	})
	return string(b)
}

// Version is the core's version.
func Version() string { return daemon.Version }

// Call runs one request of the local API (see daemon.Handler), for
// example Call("GET", "/v1/status", nil). It works whether the core is
// routing or not; a configuration saved while it routes applies at
// once.
func (c *Core) Call(method, path string, body []byte) *Response {
	c.mu.Lock()
	h := c.off.Handler()
	if c.d != nil {
		h = c.d.Handler()
	}
	c.mu.Unlock()
	return c.serve(c.sync.Over(h), method, path, body)
}

// serve answers one request. A handler that panics fails that request
// only, as in net/http's server on computers: this process holds the VPN.
func (c *Core) serve(h http.Handler, method, path string, body []byte) (resp *Response) {
	defer func() {
		if recover() != nil {
			// Where, not what: what was typed or visited stays out of the log.
			c.log.Logf("a request failed, a mistake in Snake: %s", daemon.Panicked())
			resp = &Response{Status: http.StatusInternalServerError, Body: []byte(`{"error":"` + daemon.ErrMistake.Error() + `"}`)}
		}
	}()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(body)))
	return &Response{Status: rec.Code, Body: rec.Body.Bytes()}
}

// Running reports whether the core is routing.
func (c *Core) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.d != nil
}

// start routes through sys until Stop. The core owns sys's device.
// started (may be nil) runs once routing began, still under the lock
// that Stop takes, so a Stop cannot come between the start and it.
//
// A panic fails the start, as any error does: the app's process goes on.
func (c *Core) start(sys platform.System, started func()) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.d != nil {
		// Closed as on a failed start: the core owns sys from here on.
		sys.Close()
		sys.Device().Close()
		return errors.New("already routing")
	}
	defer func() {
		if recover() == nil {
			return
		}
		c.log.Logf("the start failed, a mistake in Snake: %s", daemon.Panicked())
		if d, stop := c.d, c.stop; d != nil {
			c.d, c.stop = nil, nil
			c.dropFlow()
			d.CloseExtensions()
			c.off.HandOver(nil)
			stop()
			d.Close()
			c.sync.Ended(d)
		} else {
			sys.Close()
			sys.Device().Close()
		}
		err = daemon.ErrMistake
	}()
	d, err := c.sync.Starting(func() (*daemon.Daemon, error) { return daemon.StartLog(c.path, sys, c.log) })
	if err != nil {
		sys.Close()
		sys.Device().Close()
		return err
	}
	d.Metered = func() bool { return !c.free.Load() }
	if z := c.zone.Load(); z != nil {
		d.SetZone(z)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go daemon.WatchSleep(ctx, 2*time.Second, 10*time.Second, d.Woke)
	go d.WatchHome(ctx)
	go d.WatchClock(ctx)
	go d.WatchASN(ctx)
	go d.WatchHealth(ctx)
	c.d, c.stop = d, cancel
	c.off.HandOver(d)
	if started != nil {
		started()
	}
	c.log.Logf("snake core %s: routing through %s", daemon.Version, sys.Name())
	return nil
}

// Stop ends routing and closes the virtual interface. It does nothing
// when the core is not routing.
func (c *Core) Stop() {
	c.mu.Lock()
	d, stop := c.d, c.stop
	c.d, c.stop = nil, nil
	if d != nil {
		// With c.d, under the same lock: a start right after this Stop
		// sets its own device, which must not be wiped by this one.
		c.dropFlow()
		d.CloseExtensions()
		c.off.HandOver(nil)
	}
	c.mu.Unlock()
	if d == nil {
		return
	}
	stop()
	d.Close()
	c.sync.Ended(d)
}

// NetworkChanged tells the core that the device moved to another real
// network: the tunnels get new sessions at once, tunnels that are not
// running are opened again, and connected mode looks whether this
// network is home.
func (c *Core) NetworkChanged() {
	c.mu.Lock()
	d := c.d
	c.mu.Unlock()
	if d != nil {
		d.NetworkChanged()
	} else {
		c.sync.NetworkChanged()
	}
}

// SetOnline tells the core that the device lost its network (false) or
// has one again (true), where the app hears of it (NWPathMonitor,
// ConnectivityManager). Offline, the tunnels stop trying to connect;
// back online they connect at once.
func (c *Core) SetOnline(online bool) {
	c.mu.Lock()
	d := c.d
	c.mu.Unlock()
	if d != nil {
		d.SetOnline(online)
	}
}

// SetZone tells the core the device's time zone, for rules that go by the time of
// day: its name (Android: ZoneId.systemDefault().getId(), iPhone:
// TimeZone.current.identifier) and how many seconds it is ahead of UTC now, for a
// name that is not known here. Call it before Start, and when the system says that
// the zone changed. Without it the core goes by UTC, as Go does not know the zone
// of a phone. It is only kept in memory.
func (c *Core) SetZone(name string, ahead int32) {
	z, err := time.LoadLocation(name)
	if err != nil || name == "" || name == "Local" {
		z = time.FixedZone(name, int(ahead))
	}
	c.zone.Store(z)
	c.off.SetZone(z)
	c.mu.Lock()
	d := c.d
	c.mu.Unlock()
	if d != nil {
		d.SetZone(z)
	}
}

// SetMetered tells the core whether data costs on the network the device is
// on (Android: no NET_CAPABILITY_NOT_METERED; iPhone: NWPath.isExpensive or
// isConstrained). Nothing large is downloaded there to compare tunnels. Call
// it before Start and at every change: true before NetworkChanged, false after
// it, or the first test would still be on the old network. Until it is
// called, data costs.
func (c *Core) SetMetered(metered bool) {
	if c.free.Swap(!metered) != metered {
		return // nothing new
	}
	c.mu.Lock()
	d := c.d
	c.mu.Unlock()
	if d != nil {
		d.MeteredChanged()
	}
}

// Woke tells the core that the device has been asleep, where the app
// hears of it sooner than the core's own clock check.
func (c *Core) Woke() {
	c.mu.Lock()
	d := c.d
	c.mu.Unlock()
	if d != nil {
		d.Woke(0)
	}
}

// SetNetworks tells the core which networks the device is on (Android: the
// destinations of LinkProperties' routes but the default ones, such as
// "192.168.1.0/24"), separated by commas. A policy that routes all traffic
// leaves these alone, and takes every other private address. Call it
// before Start and at every change; "" says it is on none. Until it is
// called no such policy takes private addresses.
func (c *Core) SetNetworks(networks string) {
	list := parseNets(networks)
	c.nets.Store(&list)
}

// hostAdapter turns the app's Host into the platform's.
type hostAdapter struct {
	h    Host
	nets *atomic.Pointer[[]netip.Prefix]
}

// Networks implements platform.NetworkHost.
func (a hostAdapter) Networks() ([]netip.Prefix, bool) {
	if a.nets != nil {
		if l := a.nets.Load(); l != nil {
			return *l, true
		}
	}
	return nil, false
}

func (a hostAdapter) Protect(fd int) error {
	if !a.h.Protect(int32(fd)) {
		return errors.New("the socket could not be kept out of the virtual interface")
	}
	return nil
}

func (a hostAdapter) App(network string, src, dst netip.AddrPort) config.App {
	proto := int32(6)
	if strings.HasPrefix(network, "udp") {
		proto = 17
	}
	return hostApp(a.h.App(proto, src.Addr().Unmap().String(), int32(src.Port()), dst.Addr().Unmap().String(), int32(dst.Port())))
}

// hostApp reads a host's answer about an app: its id, then optionally
// a tab and the full path of its file.
func hostApp(answer string) config.App {
	id, file, _ := strings.Cut(answer, "\t")
	app := config.App{ID: strings.TrimSpace(id)}
	if file = strings.TrimSpace(file); strings.HasPrefix(file, "/") {
		app.Path = file
	}
	return app
}

func (a hostAdapter) Gateway() netip.Addr {
	gw, _ := netip.ParseAddr(strings.TrimSpace(a.h.Gateway()))
	return gw.Unmap()
}

func (a hostAdapter) Resolvers() []netip.Addr { return parseAddrs(a.h.Resolvers()) }

// parseAddrs reads addresses separated by commas or spaces; a zone
// ("fe80::1%wlan0") is kept, anything that is not an address skipped.
func parseAddrs(s string) []netip.Addr {
	var out []netip.Addr
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// parseNets reads networks ("192.168.1.0/24") separated by commas or
// spaces, skipping what is none.
func parseNets(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}
