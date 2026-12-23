// Package wg runs a WireGuard tunnel inside the core, with no network
// interface of its own: wireguard-go's device sits on an in-memory
// network stack, and the core opens connections through it with Dial.
// One interface (package capture) is then enough for any number of
// tunnels, on every platform.
package wg

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/shared/wgconf"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Options are what the platform supplies.
type Options struct {
	// Bind carries the tunnel's own encrypted packets. It must send them
	// outside the captured path (bound to the real network interface),
	// or the tunnel would feed itself. nil: wireguard-go's default.
	Bind conn.Bind
	// Resolve turns a peer's host name into an address, outside the
	// tunnel. nil: the system resolver.
	Resolve func(ctx context.Context, host string) (netip.Addr, error)
	// Mark, when not zero, is set on the tunnel's own packets (Linux
	// SO_MARK), so routing rules can keep them out of the captured path.
	Mark uint32
	// Logf receives errors (nil: dropped).
	Logf func(format string, args ...any)
}

// Tunnel is a running WireGuard tunnel.
type Tunnel struct {
	conf      *wgconf.Conf
	dev       *device.Device
	net       *netstack.Net
	endpoints []netip.Addr
}

// Open parses conf (a wg-quick file) and starts the tunnel.
func Open(ctx context.Context, conf string, o Options) (*Tunnel, error) {
	c, err := wgconf.Parse(conf)
	if err != nil {
		return nil, err
	}
	if len(c.Addresses) == 0 {
		return nil, errors.New("the configuration has no Address")
	}
	uapi, err := UAPI(ctx, c, o.Resolve)
	if err != nil {
		return nil, err
	}
	var local []netip.Addr
	for _, p := range c.Addresses {
		local = append(local, p.Addr())
	}
	var dns []netip.Addr
	for _, s := range c.DNS {
		if a, err := netip.ParseAddr(s); err == nil {
			dns = append(dns, a)
		}
	}
	tdev, tnet, err := netstack.CreateNetTUN(local, dns, c.Mtu())
	if err != nil {
		return nil, err
	}
	bind := o.Bind
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if o.Logf != nil {
		logger.Errorf = o.Logf
	}
	// Where the sockets send many packets per system call (Linux,
	// Android), the stack hands its packets over in batches too. With
	// one packet per call there is nothing to gain (measured), and a
	// batch would only cost wireguard-go's larger buffers.
	if bind.BatchSize() > 1 {
		tdev = newBatched(tdev, c.Mtu())
	}
	dev := device.NewDevice(tdev, bind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure: %w", err)
	}
	if o.Mark != 0 {
		if err := dev.IpcSet(fmt.Sprintf("fwmark=%d\n", o.Mark)); err != nil {
			dev.Close()
			return nil, fmt.Errorf("mark: %w", err)
		}
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("start: %w", err)
	}
	t := &Tunnel{conf: c, dev: dev, net: tnet}
	for _, line := range strings.Split(uapi, "\n") {
		if v, ok := strings.CutPrefix(line, "endpoint="); ok {
			if ap, err := netip.ParseAddrPort(v); err == nil {
				t.endpoints = append(t.endpoints, ap.Addr())
			}
		}
	}
	return t, nil
}

// UAPI renders the configuration in the wireguard-go configuration
// protocol (keys in hex, peer endpoints as addresses).
func UAPI(ctx context.Context, c *wgconf.Conf, resolve func(context.Context, string) (netip.Addr, error)) (string, error) {
	var b strings.Builder
	key, err := hexKey(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("PrivateKey: %w", err)
	}
	b.WriteString("private_key=" + key + "\n")
	if c.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	b.WriteString("replace_peers=true\n")
	for _, p := range c.Peers {
		pk, err := hexKey(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("PublicKey: %w", err)
		}
		b.WriteString("public_key=" + pk + "\n")
		if p.PresharedKey != "" {
			psk, err := hexKey(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("PresharedKey: %w", err)
			}
			b.WriteString("preshared_key=" + psk + "\n")
		}
		if p.Endpoint != "" {
			ep, err := endpoint(ctx, p.Endpoint, resolve)
			if err != nil {
				return "", err
			}
			b.WriteString("endpoint=" + ep.String() + "\n")
		}
		ka := p.Keepalive
		if ka == 0 {
			ka = wgconf.DefaultKeepalive
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			b.WriteString("allowed_ip=" + a.String() + "\n")
		}
	}
	return b.String(), nil
}

func hexKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return "", errors.New("not a WireGuard key")
	}
	return hex.EncodeToString(raw), nil
}

func endpoint(ctx context.Context, s string, resolve func(context.Context, string) (netip.Addr, error)) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint %q: %w", s, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint %q: bad port", s)
	}
	if resolve == nil {
		resolve = func(ctx context.Context, host string) (netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return netip.Addr{}, err
			}
			return ips[0].Unmap(), nil
		}
	}
	a, err := resolve(ctx, host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("Endpoint %q: %w", s, err)
	}
	return netip.AddrPortFrom(a, uint16(n)), nil
}

// DialContext opens a connection through the tunnel. network is tcp,
// tcp4, tcp6, udp, udp4 or udp6; address is an IP address and port.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	if !t.Has(ap.Addr()) {
		return nil, fmt.Errorf("dial %s: the tunnel has no %s address", address, family(ap.Addr()))
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return t.net.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4", "udp6":
		return t.net.DialUDPAddrPort(netip.AddrPort{}, ap)
	}
	return nil, fmt.Errorf("dial %s: unsupported network %s", address, network)
}

func family(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// Has reports whether the tunnel can carry traffic to an address of dst's
// family (it has a local address of that family).
func (t *Tunnel) Has(dst netip.Addr) bool {
	v4 := dst.Unmap().Is4()
	for _, p := range t.conf.Addresses {
		if p.Addr().Unmap().Is4() == v4 {
			return true
		}
	}
	return false
}

// Carries reports whether a peer takes packets for dst (AllowedIPs): the
// others are dropped without a word.
func (t *Tunnel) Carries(dst netip.Addr) bool {
	dst = dst.Unmap()
	for _, p := range t.conf.Peers {
		for _, a := range p.AllowedIPs {
			if a.Contains(dst) {
				return true
			}
		}
	}
	return false
}

// Endpoints lists the peers' outside addresses, as resolved when the
// tunnel started.
func (t *Tunnel) Endpoints() []netip.Addr { return t.endpoints }

// DNS lists the resolvers the configuration names.
func (t *Tunnel) DNS() []netip.Addr {
	var out []netip.Addr
	for _, s := range t.conf.DNS {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Stats is a tunnel's state.
type Stats struct {
	LastHandshake time.Time `json:"last_handshake"` // zero: never
	Rx            uint64    `json:"rx"`
	Tx            uint64    `json:"tx"`
}

// Stats reads the newest handshake and the byte counts over all peers.
func (t *Tunnel) Stats() (Stats, error) {
	out, err := t.dev.IpcGet()
	if err != nil {
		return Stats{}, err
	}
	var s Stats
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		n, _ := strconv.ParseUint(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			if n > 0 {
				if ts := time.Unix(int64(n), 0); ts.After(s.LastHandshake) {
					s.LastHandshake = ts
				}
			}
		case "rx_bytes":
			s.Rx += n
		case "tx_bytes":
			s.Tx += n
		}
	}
	return s, nil
}

// Close stops the tunnel.
func (t *Tunnel) Close() { t.dev.Close() }

// Refresh throws the session keys away, so the next packet starts a new
// handshake. Needed after the machine slept: wireguard-go measures a
// key's age with a clock that stands still during sleep (time.Since on
// keypair.created), so it would keep sending with a key the server
// dropped long ago, until 120 s of awake time have passed. Stopping and
// starting the device clears the keys (Peer.Stop zeroes them). Open
// connections survive: they live in the network stack, not the device.
func (t *Tunnel) Refresh() error {
	if err := t.dev.Down(); err != nil {
		return err
	}
	return t.dev.Up()
}

// Pause stops the device while the computer has no network: it sends
// no handshakes, which could only fail. Resume starts it again with
// fresh keys, as Refresh does.
func (t *Tunnel) Pause() error { return t.dev.Down() }

// Resume ends a Pause.
func (t *Tunnel) Resume() error { return t.dev.Up() }
