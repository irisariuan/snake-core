// Package snakeytest runs a real snakey server (the library's own
// listeners, router and checks) whose network is an in-memory stack, so
// tests and the end-to-end tool need no root and no second machine.
package snakeytest

import (
	"net"
	"sync"

	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/cobra"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
	"github.com/irisariuan/snakey-protocol/snakey/pass"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/cdn"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/transport"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var (
	// Gateway is the server's address inside the tunnel. It echoes on
	// TCP and UDP port 7 and says "snakey <caller>" on TCP port 80.
	Gateway = netip.MustParseAddr("10.99.0.1")
	// Device is the address every device gets.
	Device = netip.MustParseAddr("10.99.0.2")
	// Route is the one network the server carries.
	Route = netip.MustParsePrefix("10.99.0.0/24")
)

// stackDevice is a network stack as the server's packet device.
type stackDevice struct{ dev tun.Device }

func (d stackDevice) Read(b []byte) (int, error) {
	sizes := []int{0}
	for {
		n, err := d.dev.Read([][]byte{b}, sizes, 0)
		if err != nil {
			return 0, err
		}
		if n == 1 {
			return sizes[0], nil
		}
	}
}

func (d stackDevice) Write(b []byte) (int, error) {
	if _, err := d.dev.Write([][]byte{append([]byte(nil), b...)}, 0); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (d stackDevice) Close() error { return d.dev.Close() }

// Server is a running snakey server.
type Server struct {
	// Invite is the invite line, with all three protocols.
	Invite  string
	allow   *auth.AllowList
	mu      sync.Mutex
	mambas  map[mamba.Key]auth.Device
	fast    *transport.FastServer
	ep      *tunnel.Endpoint
	routes  []netip.Prefix // what Lookup gives devices (SetRoutes)
	told    string         // the invite devices are told (Tell)
	closers []func()
	token   pass.Token // the server's part of a pass token
	router  *tunnel.Router
	net     *netstack.Net
	// Grace is the grace time, in seconds, the tokens of Pass name.
	Grace int
}

// Start runs a server on loopback ports. No device is allowed yet.
func Start() (*Server, error) { return StartAt("127.0.0.1") }

// StartAt runs a server on ports of the address host.
func StartAt(host string) (*Server, error) {
	certPEM, keyPEM, pin, err := auth.GenerateIdentity("server")
	if err != nil {
		return nil, err
	}
	id, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	allow, err := auth.NewAllowList(nil)
	if err != nil {
		return nil, err
	}
	dev, nst, err := netstack.CreateNetTUN([]netip.Addr{Gateway}, nil, tunnel.DefaultMTU)
	if err != nil {
		return nil, err
	}
	router := tunnel.NewRouter(stackDevice{dev}, nil)
	go router.Run()

	ln, err := nst.ListenTCPAddrPort(netip.AddrPortFrom(Gateway, 7))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	web80, err := nst.ListenTCPAddrPort(netip.AddrPortFrom(Gateway, 80))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := web80.Accept()
			if err != nil {
				return
			}
			host, _, _ := strings.Cut(c.RemoteAddr().String(), ":")
			fmt.Fprint(c, "snakey "+host)
			c.Close()
		}
	}()
	pc, err := nst.ListenUDPAddrPort(netip.AddrPortFrom(Gateway, 7))
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()

	srv := &Server{allow: allow, mambas: map[mamba.Key]auth.Device{}, routes: []netip.Prefix{Route}, net: nst}
	ep := &tunnel.Endpoint{
		Identity: id,
		Allow:    allow,
		Lookup: func(auth.Device) (tunnel.Params, bool) {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			return tunnel.Params{
				Addresses: []netip.Prefix{netip.PrefixFrom(Device, 32)},
				Routes:    slices.Clone(srv.routes),
				DNS:       []netip.Addr{Gateway},
			}, true
		},
		Invite: func(auth.Device) string {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			return srv.told
		},
		Gateways: []netip.Addr{Gateway},
		Shape:    shape.Default,
		Serve:    router.Serve,
	}
	knock, err := auth.NewKnockKey()
	if err != nil {
		return nil, err
	}
	fast, err := transport.ListenFast(net.JoinHostPort(host, "0"), knock, ep, transport.CongestionNone)
	if err != nil {
		return nil, err
	}
	srv.fast, srv.ep, srv.router = fast, ep, router
	mkey, mpub, err := mamba.GenerateKey()
	if err != nil {
		return nil, err
	}
	mam, err := mamba.Listen(net.JoinHostPort(host, "0"), mamba.Config{Key: mkey, Device: func(k mamba.Key) (auth.Device, bool) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		d, ok := srv.mambas[k]
		return d, ok
	}}, ep)
	if err != nil {
		return nil, err
	}
	// Cobra shares the Mamba key and the Mamba device list.
	cob, err := cobra.Listen(net.JoinHostPort(host, "0"), cobra.Config{Key: mkey, Passthrough: true, Device: func(k mamba.Key) (auth.Device, bool) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		d, ok := srv.mambas[k]
		return d, ok
	}}, ep)
	if err != nil {
		mam.Close()
		return nil, err
	}
	const path = "/a-long-random-path"
	web := httptest.NewUnstartedServer(cdn.Handler(path, ep))
	wl, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, err
	}
	web.Listener.Close()
	web.Listener = wl
	web.Start()

	// The invite, built the way the snakey program builds it
	// (cmd/snakey/setup.go: prefix + base64url of this JSON).
	var inv struct {
		Version   int    `json:"v"`
		ServerPin string `json:"server_pin"`
		KnockKey  string `json:"knock_key"`
		MambaKey  string `json:"mamba_key"`
		Endpoints struct {
			QUICAddr  string   `json:"quic_addr,omitempty"`
			MambaAddr string   `json:"mamba_addr,omitempty"`
			CobraAddr string   `json:"cobra_addr,omitempty"`
			WSURL     string   `json:"ws_url,omitempty"`
			PinOuter  bool     `json:"pin_outer,omitempty"`
			Order     []string `json:"order,omitempty"`
		} `json:"endpoints"`
	}
	inv.Version = 1
	inv.ServerPin = pin
	inv.KnockKey = knock.String()
	inv.Endpoints.QUICAddr = fast.Addr().String()
	inv.Endpoints.WSURL = "ws" + strings.TrimPrefix(web.URL, "http") + path
	inv.MambaKey = mpub.String()
	inv.Endpoints.MambaAddr = mam.Addr().String()
	inv.Endpoints.CobraAddr = cob.Addr().String()
	inv.Endpoints.Order = []string{"mamba", "cobra", "quic", "ws"}
	raw, _ := json.Marshal(inv)
	srv.closers = []func(){web.Close, func() { fast.Close() }, func() { mam.Close() }, func() { cob.Close() }, func() { dev.Close() }}
	srv.Invite = "snakey-invite:" + base64.RawURLEncoding.EncodeToString(raw)
	srv.token = pass.Token{ServerPin: pin, QUICAddr: inv.Endpoints.QUICAddr, KnockKey: inv.KnockKey,
		MambaAddr: inv.Endpoints.MambaAddr, CobraAddr: inv.Endpoints.CobraAddr, MambaKey: inv.MambaKey, WSURL: inv.Endpoints.WSURL, Order: inv.Endpoints.Order}
	return srv, nil
}

// SetRoutes changes the routes devices are given and tells connected
// devices in their sessions.
func (s *Server) SetRoutes(routes ...netip.Prefix) (updated, closed int) {
	s.mu.Lock()
	s.routes = routes
	s.mu.Unlock()
	return s.ep.Refresh()
}

// Sessions is how many sessions the server runs now. A client's dial can
// return a moment before the server has counted its session.
func (s *Server) Sessions() int { return s.ep.Sessions() }

// Tell changes the invite devices are told (as if the server moved) and
// tells connected devices.
func (s *Server) Tell(invite string) (updated, closed int) {
	s.mu.Lock()
	s.told = invite
	s.mu.Unlock()
	return s.ep.Refresh()
}

// AllowMamba lets in, over Mamba, the device with this pin and Mamba
// public key (the way the snakey program's device entry pairs them).
func (s *Server) AllowMamba(pin, pub string) error {
	k, err := mamba.ParseKey(pub)
	if err != nil {
		return err
	}
	// The same name as the pin's entry, as the snakey program pairs
	// them (Endpoint.Refresh checks it).
	name := "mamba-" + pin[:8]
	if d, ok := s.allow.Lookup(pin); ok {
		name = d.Name
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mambas[k] = auth.Device{Name: name, Pin: pin}
	return nil
}

// Allow replaces the list of devices the server lets in, by their pins.
func (s *Server) Allow(pins ...string) error {
	var list []auth.Device
	for i, p := range pins {
		list = append(list, auth.Device{Name: fmt.Sprintf("device%d", i), Pin: p})
	}
	return s.allow.Replace(list)
}

// Pass lets in the device with this pin and Mamba public key, as a pass
// with this id would, and returns the token for it. (The real server's
// passes, with one session each, are snakey-protocol's snakey/pass;
// this stands in for them.)
func (s *Server) Pass(id, pin, mambaPub string) (string, error) {
	if err := s.Allow(pin); err != nil {
		return "", err
	}
	if err := s.AllowMamba(pin, mambaPub); err != nil {
		return "", err
	}
	t := s.token
	t.ID, t.Issuer, t.UseBy, t.Grace = id, "router", time.Now().Add(5*time.Minute).Unix(), s.Grace
	return t.String(), nil
}

// Token is the server's part of a pass token.
func (s *Server) Token() pass.Token { return s.token }

// Serve answers HTTP at a port of the server's tunnel address, such as
// pass.DefaultPort.
func (s *Server) Serve(port uint16, h http.Handler) error {
	ln, err := s.net.ListenTCPAddrPort(netip.AddrPortFrom(Gateway, port))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	s.closers = append([]func(){func() { srv.Close() }}, s.closers...)
	return nil
}

// Kick closes the sessions of the device, as an outage would end them.
func (s *Server) Kick() { s.router.Kick([]netip.Prefix{netip.PrefixFrom(Device, Device.BitLen())}) }

// DropQUIC closes the quic listener, as a network that blocks UDP would.
func (s *Server) DropQUIC() { s.fast.Close() }

// Close stops the server.
func (s *Server) Close() {
	for _, c := range s.closers {
		c()
	}
}
