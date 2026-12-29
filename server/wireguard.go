package server

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/wg"
)

// WireGuard is a WireGuard server for devices without the Snake app. As
// with the snakey server, what they send goes into a capture stack
// instead of an interface of the system, and from there to the engine,
// so it needs no forwarding, NAT or driver. Its methods are safe for
// concurrent use.
type WireGuard struct {
	o Options

	// op is held for a whole Apply, Rebind, recheck or Close.
	op        sync.Mutex
	closed    bool
	quit      chan struct{}
	watchOnce sync.Once

	mu   sync.Mutex // conf, err and run
	conf config.WireGuard
	err  string
	run  *wgRun // nil: not running

	live atomic.Pointer[wgClients] // nil: not running
	locals
}

// wgRun is a running server.
type wgRun struct {
	dev *device.Device
	stk *capture.Stack
}

// wgClients are the clients let in, by address.
type wgClients struct {
	gw     netip.Prefix
	byAddr map[netip.Addr]string
}

// WireGuardPublicKey is the server's key as its clients know it, "" for none.
func WireGuardPublicKey(c *config.WireGuard) string {
	k, err := wgKey(c.PrivateKey)
	if err != nil {
		return ""
	}
	return wgPublic(k)
}

// WireGuardStatus is the WireGuard server's state.
type WireGuardStatus struct {
	On      bool   `json:"on"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// Address is the server's address in the clients' network.
	Address   string `json:"address,omitempty"`
	Port      int    `json:"port,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	// Connected are the clients heard from lately (wgFresh).
	Connected []WireGuardSession `json:"connected,omitempty"`
}

// WireGuardSession is a client heard from lately.
type WireGuardSession struct {
	Name string `json:"name"`
	From string `json:"from"`
	// Handshake is the last one; Rx is what the client sent, Tx what it
	// got, in bytes.
	Handshake time.Time `json:"handshake"`
	Rx        uint64    `json:"rx"`
	Tx        uint64    `json:"tx"`
}

// wgFresh: a client in use makes a new handshake every two minutes
// (WireGuard's REKEY_AFTER_TIME; profiles have a keepalive), and a key
// ends after three (REJECT_AFTER_TIME).
const wgFresh = device.RejectAfterTime

// wgMTU is the size of the clients' packets at most: what WireGuard apps
// use themselves.
const wgMTU = device.DefaultMTU

// NewWireGuard makes a server that is off.
func NewWireGuard(o Options) *WireGuard {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return &WireGuard{o: o, quit: make(chan struct{})}
}

// CannotRun: this device cannot run a server.
func (w *WireGuard) CannotRun() bool { return w.o.Control == nil }

// FillWireGuard makes the server's key if c lacks it, and says whether it
// did. A key that is no key is an error.
func FillWireGuard(c *config.WireGuard) (bool, error) {
	if c.PrivateKey != "" {
		_, err := wgKey(c.PrivateKey)
		return false, err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	c.PrivateKey = base64.StdEncoding.EncodeToString(k.Bytes())
	return true, nil
}

// wgKey reads a private key.
func wgKey(s string) (*ecdh.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("wireguard: the server's key is not valid")
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, errors.New("wireguard: the server's key is not valid")
	}
	return k, nil
}

func wgPublic(k *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// AddWireGuardClient adds a client called name to c, which has its key
// (FillWireGuard), and returns the configuration for its WireGuard app,
// for a server reached at host. It holds the client's private key, which
// is not kept: it is handed out once.
func AddWireGuardClient(c *config.WireGuard, name, host string) (string, error) {
	host = strings.TrimSpace(host)
	if !goodHost(host) {
		return "", errors.New("wireguard: set the server's host (the name or address devices dial)")
	}
	srv, err := wgKey(c.PrivateKey)
	if err != nil {
		return "", err
	}
	p, err := c.WireGuardNet()
	if err != nil {
		return "", err
	}
	gw := wgGateway(p)
	a, err := wgNextAddress(c, p)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	c.LastAddress = a.String()
	c.Clients = append(c.Clients, config.WireGuardClient{Name: strings.TrimSpace(name), PublicKey: wgPublic(k), Address: a.String()})
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32, %s/128
DNS = %s

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
PersistentKeepalive = 25
`, base64.StdEncoding.EncodeToString(k.Bytes()), a, wgAddr6(a), gw.Addr(), wgPublic(srv),
		net.JoinHostPort(host, strconv.Itoa(c.UDPPort()))), nil
}

// wgNextAddress is the first free address after the last one given out,
// or else the first free one at all.
func wgNextAddress(c *config.WireGuard, p netip.Prefix) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, cl := range c.Clients {
		if a, err := netip.ParseAddr(cl.Address); err == nil {
			used[a] = true
		}
	}
	first := p.Addr().Next().Next() // after the server's own
	starts := []netip.Addr{first}
	if last, err := netip.ParseAddr(c.LastAddress); err == nil && p.Contains(last) && !last.Less(first) {
		starts = []netip.Addr{last.Next(), first}
	}
	for _, a := range starts {
		for ; a.IsValid() && a.Less(lastAddr(p)); a = a.Next() {
			if !used[a] {
				return a, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("wireguard: no free address left in %s", p)
}

// goodHost: a name or address, without a port, that can stand in the
// configuration file.
func goodHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == ':' || r == '_') {
			return false
		}
	}
	return h[0] != '-' && strings.Count(h, ":") != 1
}

// wgGateway is the server's own address in the clients' network p: the
// first.
func wgGateway(p netip.Prefix) netip.Prefix { return netip.PrefixFrom(p.Addr().Next(), p.Bits()) }

// wgNet6 is where clients get an IPv6 address, the last four bytes their
// IPv4 one. The server carries no IPv6: with an address, the clients'
// IPv6 comes here and is refused, instead of going around the
// policies (without one, some systems leave IPv6 out of the tunnel).
var wgNet6 = netip.MustParseAddr("fd53:6e61:6b66::")

func wgAddr6(a netip.Addr) netip.Addr {
	b, v4 := wgNet6.As16(), a.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// Device names the client with address a, while the server runs.
func (w *WireGuard) Device(a netip.Addr) (string, bool) {
	l := w.live.Load()
	if l == nil {
		return "", false
	}
	n, ok := l.byAddr[a.Unmap()]
	return n, ok
}

// Apply brings the server to c, whose key is there (FillWireGuard). A
// change of the clients is made in place: the others stay connected.
func (w *WireGuard) Apply(c config.WireGuard) error {
	w.op.Lock()
	defer w.op.Unlock()
	if w.closed {
		return nil
	}
	c.Clients = slices.Clone(c.Clients)
	w.mu.Lock()
	old, run := w.conf, w.run
	w.conf = c
	w.mu.Unlock()
	if !c.On {
		w.halt(nil)
		return nil
	}
	w.watchOnce.Do(func() { go w.watch() })
	if run != nil {
		same := old
		same.Clients, same.LastAddress = c.Clients, c.LastAddress
		if reflect.DeepEqual(same, c) {
			err := w.setClients(run, &c, old.Clients)
			if err == nil {
				return nil
			}
			w.o.Logf("wireguard server: %v; starting again", err)
		}
	}
	w.halt(nil)
	return w.start(&c)
}

// setClients changes the running server's clients from old to c's.
func (w *WireGuard) setClients(run *wgRun, c *config.WireGuard, old []config.WireGuardClient) error {
	var b strings.Builder
	for _, o := range old {
		if !slices.ContainsFunc(c.Clients, func(x config.WireGuardClient) bool { return x.PublicKey == o.PublicKey }) {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hexOf(o.PublicKey))
		}
	}
	for _, n := range c.Clients {
		if !slices.Contains(old, n) {
			b.WriteString(peerConf(n))
		}
	}
	// A removed client is out before its address can be another's.
	if b.Len() > 0 {
		if err := run.dev.IpcSet(b.String()); err != nil {
			return err
		}
	}
	return w.setLive(c)
}

func (w *WireGuard) setLive(c *config.WireGuard) error {
	p, err := c.WireGuardNet()
	if err != nil {
		return err
	}
	l := &wgClients{gw: wgGateway(p), byAddr: map[netip.Addr]string{}}
	for _, cl := range c.Clients {
		a, err := netip.ParseAddr(cl.Address)
		if err != nil {
			return err
		}
		l.byAddr[a] = cl.Name
	}
	w.live.Store(l)
	return nil
}

// hexOf is a key as wireguard-go's configuration protocol has it.
func hexOf(b64 string) string {
	b, _ := base64.StdEncoding.DecodeString(b64) // validated (config)
	return hex.EncodeToString(b)
}

// peerConf lets a client in, from its own addresses only.
func peerConf(c config.WireGuardClient) string {
	a := netip.MustParseAddr(c.Address) // validated (config)
	return fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nallowed_ip=%s/128\n", hexOf(c.PublicKey), a, wgAddr6(a))
}

// wgTun is the device's side of the two joined virtual interfaces. It
// says nothing about its state: wireguard-go starts by itself on an "up"
// event, before it has its port and mark.
type wgTun struct {
	*platform.ChanDevice
	events chan tun.Event
	once   sync.Once
}

func (t *wgTun) Events() <-chan tun.Event { return t.events }

func (t *wgTun) Close() error {
	t.once.Do(func() { close(t.events) })
	return t.ChanDevice.Close()
}

// start runs c. w.op is held.
func (w *WireGuard) start(c *config.WireGuard) error {
	run, err := w.open(c)
	if err != nil {
		err = fmt.Errorf("wireguard server: %w", err)
		w.mu.Lock()
		w.err = err.Error()
		w.mu.Unlock()
		return err
	}
	w.mu.Lock()
	w.run, w.err = run, ""
	w.mu.Unlock()
	w.o.Logf("wireguard server listening: UDP %d, %d client(s)", c.UDPPort(), len(c.Clients))
	return nil
}

func (w *WireGuard) open(c *config.WireGuard) (*wgRun, error) {
	if w.CannotRun() {
		return nil, errors.New("this device cannot run a server")
	}
	key, err := wgKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	p, err := c.WireGuardNet()
	if err != nil {
		return nil, err
	}
	if err := overlapsLocal(wgGateway(p)); err != nil {
		return nil, err
	}
	w.refreshLocal()
	var stack *platform.ChanDevice
	t := &wgTun{events: make(chan tun.Event)}
	t.ChanDevice = platform.NewChanDevice("wireguard-server", wgMTU, bridgeQueue, func(b []byte) { stack.Inject(b) })
	stack = platform.NewChanDevice("wireguard-server-stack", wgMTU, bridgeQueue, func(b []byte) { t.Inject(b) })
	stk, err := capture.New(stack, wgHandler{w}, capture.Options{})
	if err != nil {
		stack.Close()
		return nil, err
	}
	bind := wg.ControlBind(w.o.Control)
	if w.o.Mark != 0 {
		bind = conn.NewStdNetBind()
	}
	// What keeps it from starting is returned, and in the status: not
	// logged as well at each new try (recheck).
	var up atomic.Bool
	dev := device.NewDevice(t, bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) {
		if up.Load() {
			w.o.Logf("wireguard server: "+f, a...)
		}
	}})
	run := &wgRun{dev: dev, stk: stk}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\n", hex.EncodeToString(key.Bytes()), c.UDPPort())
	if w.o.Mark != 0 {
		fmt.Fprintf(&b, "fwmark=%d\n", w.o.Mark)
	}
	for _, cl := range c.Clients {
		b.WriteString(peerConf(cl))
	}
	if err := dev.IpcSet(b.String()); err != nil {
		run.close()
		return nil, err
	}
	if err := w.setLive(c); err != nil {
		run.close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		w.live.Store(nil)
		run.close()
		return nil, fmt.Errorf("UDP port %d: %w", c.UDPPort(), err)
	}
	up.Store(true)
	return run, nil
}

func (r *wgRun) close() {
	r.dev.Close() // closes its side of the interfaces too
	r.stk.Close()
}

// halt stops the running server; why is the status's error. w.op is held.
func (w *WireGuard) halt(why error) {
	w.mu.Lock()
	run := w.run
	w.run, w.err = nil, ""
	if why != nil {
		w.err = why.Error()
	}
	w.mu.Unlock()
	w.live.Store(nil)
	if run != nil {
		run.close()
	}
}

// watch runs recheck until Close.
func (w *WireGuard) watch() {
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	for {
		select {
		case <-w.quit:
			return
		case <-t.C:
			w.recheck()
		}
	}
}

// recheck stops a running server whose network this computer has joined
// since, and starts one that could not start once it can.
func (w *WireGuard) recheck() {
	w.op.Lock()
	defer w.op.Unlock()
	w.mu.Lock()
	c, run := w.conf, w.run
	w.mu.Unlock()
	if w.closed || !c.On {
		return
	}
	p, err := c.WireGuardNet()
	if err != nil {
		return
	}
	if run == nil {
		w.start(&c)
		return
	}
	w.refreshLocal()
	if err := overlapsLocal(wgGateway(p)); err != nil {
		w.halt(fmt.Errorf("wireguard server: %w", err))
		w.o.Logf("wireguard server: stopped: %v", err)
	}
}

// NetworkChanged looks at this computer's own addresses again.
func (w *WireGuard) NetworkChanged() { w.refreshLocal() }

// Rebind gives a running server new sockets, where a socket is bound to
// the network's interface (macOS, Windows), after the computer moved to
// another network. The clients' sessions stay.
func (w *WireGuard) Rebind() error {
	w.op.Lock()
	defer w.op.Unlock()
	w.mu.Lock()
	c, run := w.conf, w.run
	w.mu.Unlock()
	if w.closed || !c.On {
		return nil
	}
	if run != nil {
		if err := run.dev.BindUpdate(); err == nil {
			return nil
		}
		w.halt(nil)
	}
	return w.start(&c)
}

// Close stops the server for good.
func (w *WireGuard) Close() {
	w.op.Lock()
	defer w.op.Unlock()
	w.halt(nil)
	if !w.closed {
		close(w.quit)
	}
	w.closed = true
}

// Status is the server's state.
func (w *WireGuard) Status() WireGuardStatus {
	w.mu.Lock()
	c, run := w.conf, w.run
	st := WireGuardStatus{On: c.On, Running: run != nil, Error: w.err}
	w.mu.Unlock()
	if !c.On {
		return st
	}
	st.Port = c.UDPPort()
	if p, err := c.WireGuardNet(); err == nil {
		st.Address = wgGateway(p).String()
	}
	if k, err := wgKey(c.PrivateKey); err == nil {
		st.PublicKey = wgPublic(k)
	}
	if run != nil {
		if text, err := run.dev.IpcGet(); err == nil {
			st.Connected = wgSessions(text, c.Clients)
		}
	}
	return st
}

// wgSessions reads the clients heard from lately out of wireguard-go's
// state.
func wgSessions(text string, clients []config.WireGuardClient) []WireGuardSession {
	names := map[string]string{}
	for _, c := range clients {
		names[hexOf(c.PublicKey)] = c.Name
	}
	var out []WireGuardSession
	var s WireGuardSession
	var sec int64
	flush := func() {
		if s.Handshake = time.Unix(sec, 0); s.Name != "" && time.Since(s.Handshake) < wgFresh {
			out = append(out, s)
		}
		s, sec = WireGuardSession{}, 0
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "public_key":
			flush()
			s.Name = names[v]
		case "endpoint":
			s.From = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			s.Rx, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			s.Tx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	flush()
	slices.SortFunc(out, func(a, b WireGuardSession) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// wgHandler takes the connections the clients open and hands those a
// device may make to the engine. IPv6 is refused (wgNet6).
type wgHandler struct{ w *WireGuard }

func (h wgHandler) dest(src, dst netip.AddrPort) (netip.AddrPort, bool) {
	l := h.w.live.Load()
	if l == nil {
		return dst, false
	}
	// wireguard-go lets a client send only from its own addresses.
	if _, ok := l.byAddr[src.Addr().Unmap()]; !ok {
		return dst, false
	}
	return reach(l.gw, h.w.o.Resolver, h.w.isLocal, dst)
}

func (h wgHandler) TCP(src, dst netip.AddrPort, accept func() (net.Conn, error), reject func()) {
	if l := h.w.live.Load(); l != nil {
		if _, ok := l.byAddr[src.Addr().Unmap()]; ok && takeOwn(h.w.o, l.gw, h.w.isKnownLocal, dst, accept) {
			return
		}
	}
	to, ok := h.dest(src, dst)
	if !ok {
		reject()
		return
	}
	h.w.o.Handler.TCP(src, to, accept, reject)
}

func (h wgHandler) UDP(src, dst netip.AddrPort, c net.Conn) {
	to, ok := h.dest(src, dst)
	if !ok {
		c.Close()
		return
	}
	h.w.o.Handler.UDP(src, to, c)
}
