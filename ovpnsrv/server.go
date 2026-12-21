// Package ovpnsrv runs an OpenVPN 2 server (the openvpn program) for
// devices with any OpenVPN app, as package server runs the snakey
// server. OpenVPN 3, whose library the client side uses, has no server.
//
// openvpn makes a tun interface of its own (Linux: snakeovpn; macOS: a
// utun; Windows: its data channel offload adapter, or TAP-Windows6 for
// TCP, which offload does not serve). Its clients' packets are
// forwarded from there into the capture as gateway mode's devices are
// (platform.ForwardHub): the same fail-closed rules keep them to the
// policies. Each client has a certificate of its own and a fixed
// address (client-config-dir, ccd-exclusive: only listed clients get
// in), by which its connections are named.
package ovpnsrv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
)

// Options are what a Server needs.
type Options struct {
	// Binary is the openvpn program ("": Find).
	Binary string
	// Dir is a private directory (only root or SYSTEM may read it) for
	// the configuration, which holds the server's key. RunDir is for
	// what openvpn reads after it drops root (Linux, macOS): the
	// clients' files; "" is Dir.
	Dir, RunDir string
	// Forward forwards the interface's clients into the capture ("":
	// stops); nil: this computer cannot (the server does not start).
	Forward func(ifname string, nets []netip.Prefix) error
	// DNS is the address clients use for lookups (the capture's).
	DNS  netip.Addr
	Logf func(string, ...any)
}

// Status is the server's state, for the apps.
type Status struct {
	On      bool   `json:"on"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	// Interface is openvpn's tun interface.
	Interface string `json:"interface,omitempty"`
	// Connected are the clients connected now (by name), and from where.
	Connected []Connected `json:"connected,omitempty"`
}

// Connected is a client connected now.
type Connected struct {
	Name string `json:"name"`
	From string `json:"from"`
}

// Server runs openvpn while its configuration is on.
type Server struct {
	o Options

	mu      sync.Mutex
	conf    config.OpenVPN
	names   map[netip.Addr]string // client address -> name, while running
	net     netip.Prefix
	ifname  string
	err     string
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
}

// New makes a Server; Apply starts it.
func New(o Options) *Server {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.RunDir == "" {
		o.RunDir = o.Dir
	}
	return &Server{o: o}
}

// Find is the openvpn program: SNAKE_OPENVPN, the one shipped beside
// this program (in openvpn/ or the same folder), then PATH and the
// places installers put it.
func Find() (string, error) {
	if p := os.Getenv("SNAKE_OPENVPN"); p != "" {
		return p, nil
	}
	name := "openvpn"
	if runtime.GOOS == "windows" {
		name = "openvpn.exe"
	}
	var try []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		try = append(try, filepath.Join(d, "openvpn", name), filepath.Join(d, name))
	}
	if p, err := exec.LookPath(name); err == nil {
		try = append(try, p)
	}
	switch runtime.GOOS {
	case "windows":
		try = append(try, `C:\Program Files\OpenVPN\bin\openvpn.exe`)
	case "darwin":
		try = append(try, "/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn")
	default:
		try = append(try, "/usr/sbin/openvpn", "/usr/local/sbin/openvpn")
	}
	for _, p := range try {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("openvpn: the openvpn program was not found")
}

// Apply starts, restarts or stops the server for c. c's keys must be
// there (Fill).
func (s *Server) Apply(c config.OpenVPN) error {
	s.mu.Lock()
	same := reflect.DeepEqual(s.conf, c) && s.cancel != nil
	s.mu.Unlock()
	if same {
		return nil
	}
	s.stop()
	s.mu.Lock()
	s.conf = c
	s.err = ""
	s.mu.Unlock()
	if !c.On {
		return nil
	}
	if s.o.Forward == nil {
		return s.fail(errors.New("openvpn: this computer cannot forward the clients into the policies"))
	}
	if err := Check(&c); err != nil {
		return s.fail(err)
	}
	p, err := c.OpenVPNNet()
	if err != nil {
		return s.fail(err)
	}
	bin := s.o.Binary
	if bin == "" {
		if bin, err = Find(); err != nil {
			return s.fail(err)
		}
	}
	confPath, err := s.write(&c)
	if err != nil {
		return s.fail(err)
	}
	names := map[netip.Addr]string{}
	for _, cl := range c.Clients {
		if a, err := netip.ParseAddr(cl.Address); err == nil {
			names[a] = cl.Name
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.mu.Lock()
	s.names, s.net, s.cancel, s.done = names, p, cancel, done
	s.mu.Unlock()
	go s.run(ctx, done, bin, confPath, c.OpenVPNServerAddr())
	return nil
}

func (s *Server) fail(err error) error {
	s.mu.Lock()
	s.err = err.Error()
	s.mu.Unlock()
	return err
}

// Close stops the server.
func (s *Server) Close() { s.stop() }

func (s *Server) stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.cancel, s.done = nil, nil
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// write writes openvpn's configuration and the clients' files.
func (s *Server) write(c *config.OpenVPN) (string, error) {
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		return "", err
	}
	ccd := filepath.Join(s.o.RunDir, "ccd")
	// Made again each time: a removed client's file goes with it.
	if err := os.RemoveAll(ccd); err != nil {
		return "", err
	}
	if err := os.MkdirAll(ccd, 0o755); err != nil {
		return "", err
	}
	os.Chmod(s.o.RunDir, 0o755)
	p, _ := c.OpenVPNNet()
	mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
	for _, cl := range c.Clients {
		if err := os.WriteFile(filepath.Join(ccd, cl.CN), []byte("ifconfig-push "+cl.Address+" "+mask+"\n"), 0o644); err != nil {
			return "", err
		}
	}
	user, group := dropTo()
	text := ServerConf(c, ServerConfOptions{
		Dev: devLines(c), CCD: ccd, Status: filepath.Join(s.o.RunDir, "status"),
		DNS: s.o.DNS, User: user, Group: group,
	})
	path := filepath.Join(s.o.Dir, "server.conf")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// devLines are the interface lines per system.
func devLines(c *config.OpenVPN) string {
	switch runtime.GOOS {
	case "linux":
		return "dev snakeovpn\ndev-type tun"
	case "darwin":
		return "dev utun\ndev-type tun"
	case "windows":
		if c.TCP {
			// Data channel offload serves UDP servers only
			// (ovpn-dco-win's README): TAP-Windows6 then.
			return "dev tun\ndisable-dco\nwindows-driver tap-windows6"
		}
		return "dev tun"
	}
	return "dev tun"
}

// ServerConfOptions are the parts of the configuration that depend on
// the computer.
type ServerConfOptions struct {
	Dev, CCD, Status string
	DNS              netip.Addr
	User, Group      string
}

// ServerConf is openvpn's configuration for c.
func ServerConf(c *config.OpenVPN, o ServerConfOptions) string {
	p, _ := c.OpenVPNNet()
	port := c.Port
	if port == 0 {
		port = config.DefaultOpenVPNPort
	}
	proto := "udp"
	if c.TCP {
		proto = "tcp-server"
	}
	esc := func(path string) string { return `"` + strings.ReplaceAll(path, `\`, `\\`) + `"` }
	var b strings.Builder
	fmt.Fprintf(&b, `%s
proto %s
port %d
server %s %s
topology subnet
dh none
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
tls-version-min 1.2
verify-client-cert require
remote-cert-tls client
client-config-dir %s
ccd-exclusive
push "redirect-gateway def1"
`, o.Dev, proto, port, p.Addr(), net.IP(net.CIDRMask(p.Bits(), 32)), esc(o.CCD))
	if o.DNS.IsValid() {
		fmt.Fprintf(&b, "push \"dhcp-option DNS %s\"\n", o.DNS)
	}
	fmt.Fprintf(&b, `keepalive 10 60
persist-key
persist-tun
status %s 5
status-version 2
verb 3
`, esc(o.Status))
	if o.User != "" {
		fmt.Fprintf(&b, "user %s\n", o.User)
	}
	if o.Group != "" {
		fmt.Fprintf(&b, "group %s\n", o.Group)
	}
	fmt.Fprintf(&b, "<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n<tls-crypt>\n%s</tls-crypt>\n",
		ensureNL(c.CA), ensureNL(c.Cert), ensureNL(c.Key), ensureNL(c.TLSCrypt))
	return b.String()
}

// run keeps openvpn running until ctx ends, and forwards its interface.
func (s *Server) run(ctx context.Context, done chan struct{}, bin, conf string, self netip.Addr) {
	defer close(done)
	defer func() {
		s.mu.Lock()
		forwarded := s.ifname != ""
		s.ifname, s.running = "", false
		s.mu.Unlock()
		if forwarded {
			if err := s.o.Forward("", nil); err != nil {
				s.o.Logf("openvpn: %v", err)
			}
		}
	}()
	wait := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := s.once(ctx, bin, conf, self)
		if ctx.Err() != nil {
			return
		}
		s.o.Logf("openvpn: %v; starting again", err)
		s.fail(err)
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if wait < 30*time.Second {
			wait *= 2
		}
	}
}

// once runs openvpn until it exits or ctx ends.
func (s *Server) once(ctx context.Context, bin, conf string, self netip.Addr) error {
	cmd := exec.Command(bin, "--config", conf)
	cmd.Dir = s.o.Dir
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start openvpn: %w", err)
	}
	exited := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			s.o.Logf("openvpn: %s", sc.Text())
		}
		exited <- cmd.Wait()
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			cmd.Process.Kill()
			<-exited
			return ctx.Err()
		case err := <-exited:
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
			if err == nil {
				err = errors.New("openvpn stopped")
			}
			return fmt.Errorf("openvpn: %w", err)
		case <-tick.C:
			s.look(self)
		}
	}
}

// look finds openvpn's interface by the server's address and keeps it
// forwarded (again each time: forwarding puts back what changed).
func (s *Server) look(self netip.Addr) {
	ifname := interfaceWith(self)
	s.mu.Lock()
	p, old := s.net, s.ifname
	s.mu.Unlock()
	if ifname == "" {
		if old != "" {
			// Gone: nothing is forwarded from a name that may come back
			// as another interface.
			s.o.Forward("", nil)
			s.mu.Lock()
			s.ifname, s.running = "", false
			s.mu.Unlock()
		}
		return
	}
	if err := s.o.Forward(ifname, []netip.Prefix{p}); err != nil {
		s.o.Forward("", nil)
		s.fail(fmt.Errorf("openvpn: %w", err))
		s.mu.Lock()
		s.ifname, s.running = "", false
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	if old != ifname {
		s.o.Logf("openvpn: clients on %s", ifname)
	}
	s.ifname, s.running, s.err = ifname, true, ""
	s.mu.Unlock()
}

// interfaceWith is the interface that has address a ("": none).
func interfaceWith(a netip.Addr) string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
				return ifc.Name
			}
		}
	}
	return ""
}

// Device names a client by its address while the server runs.
func (s *Server) Device(a netip.Addr) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return "", false
	}
	n, ok := s.names[a.Unmap()]
	return n, ok
}

// Has: a is in the clients' network while the server runs (not a
// stranger to gateway mode).
func (s *Server) Has(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running && s.net.Contains(a.Unmap())
}

// Status is the server's state.
func (s *Server) Status() Status {
	s.mu.Lock()
	st := Status{On: s.conf.On, Running: s.running, Error: s.err, Interface: s.ifname}
	byCN := map[string]string{}
	for _, c := range s.conf.Clients {
		byCN[c.CN] = c.Name
	}
	running := s.running
	s.mu.Unlock()
	if running {
		if b, err := os.ReadFile(filepath.Join(s.o.RunDir, "status")); err == nil {
			st.Connected = connected(string(b), byCN)
		}
	}
	return st
}

// connected reads status-version 2's CLIENT_LIST lines
// (CLIENT_LIST,Common Name,Real Address,...).
func connected(status string, byCN map[string]string) []Connected {
	var out []Connected
	for _, line := range strings.Split(status, "\n") {
		f := strings.Split(strings.TrimSpace(line), ",")
		if len(f) < 3 || f[0] != "CLIENT_LIST" {
			continue
		}
		if n, ok := byCN[f[1]]; ok {
			out = append(out, Connected{Name: n, From: f[2]})
		}
	}
	return out
}
