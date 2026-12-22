// Package ovpnsrv runs an OpenVPN 2 server (the openvpn program) for
// devices with any OpenVPN app, as package server runs the snakey
// server. OpenVPN 3, whose library the client side uses, has no server.
//
// openvpn has a tun interface of its own (Linux: snakeovpn, made by the
// helper without forwarding; macOS: a utun; Windows: its data channel
// offload adapter, or TAP-Windows6 for TCP, which offload does not
// serve). Its clients' packets are forwarded from there into the
// capture as gateway mode's devices are (platform.ForwardHub): the same
// fail-closed rules keep them to the policies. When that forwarding
// fails, openvpn is stopped. Clients' IPv6 is sent into the tunnel and
// refused there (block-ipv6), and Windows clients may not ask other
// DNS servers (block-outside-dns). Each client has a certificate of its own and a fixed
// address (client-config-dir, ccd-exclusive: only listed clients get
// in), by which its connections are named.
package ovpnsrv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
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
	DNS netip.Addr
	// Mark is the mark of the helper's own packets (Linux): openvpn's
	// have it too, so its answers to the clients leave by the real
	// network and not into the capture. 0: none.
	Mark uint32
	// Local is this computer's address on the real network. openvpn
	// listens only there, which on Windows keeps its answers out of the
	// capture (an answer from any address follows the capture's
	// routes); Rebind follows a change. nil: openvpn listens on every
	// address and answers as Mark or multihome says.
	Local func() (netip.Addr, error)
	Logf  func(string, ...any)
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

	// applyMu keeps Apply and Close apart.
	applyMu sync.Mutex
	closed  bool
	local   netip.Addr // where openvpn listens (Options.Local)

	mu      sync.Mutex
	tried   bool // Forward was called for this run of openvpn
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
	s := &Server{o: o}
	// One left by a helper that ended, also if the server is not
	// switched on again.
	s.killStale()
	// Nothing of this helper runs yet: openvpn's interface, if there
	// is one, is left over (with its addresses) and goes.
	s.removeDev()
	return s
}

// testProgram is the openvpn program the package's tests name
// (SNAKE_TEST_OPENVPN, read only in tests: the root/SYSTEM helper and
// its elevated installer take no program from the environment).
var testProgram string

// Find is the openvpn program: the tests' own, else the first
// of the places this system's helper keeps it (findPlaces: the one
// installed with the helper first) that only root or the
// administrators can change, as the helper runs it with their rights.
func Find() (string, error) {
	if testProgram != "" {
		return testProgram, nil
	}
	for _, p := range findPlaces() {
		if real, ok := trusted(p); ok {
			return real, nil
		}
	}
	if runtime.GOOS == "linux" {
		return "", errors.New("openvpn: the openvpn program was not found: install your system's openvpn package")
	}
	return "", errors.New("openvpn: the openvpn program was not found: install the helper again from the app")
}

// Apply starts, restarts or stops the server for c. c's keys must be
// there (Fill).
func (s *Server) Apply(c config.OpenVPN) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.closed {
		return errors.New("openvpn: the helper is closing")
	}
	s.mu.Lock()
	old, running := s.conf, s.cancel != nil
	s.mu.Unlock()
	if running && reflect.DeepEqual(old, c) {
		return nil
	}
	// A new client needs only its file (openvpn reads it when the client
	// connects): the others stay connected.
	if running && onlyAdded(old, c) {
		if err := s.addClients(&c, len(old.Clients)); err == nil {
			return nil
		} else {
			s.o.Logf("openvpn: %v; starting again", err)
		}
	}
	return s.restart(c)
}

// Rebind follows a network change: where openvpn listens on this
// computer's address (Options.Local) and that is another now, it starts
// again.
func (s *Server) Rebind() error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	c := s.conf
	s.mu.Unlock()
	if s.closed || s.o.Local == nil || !c.On {
		return nil
	}
	if a, err := s.o.Local(); err != nil || a == s.local {
		return err
	}
	return s.restart(c)
}

// restart stops openvpn and starts it for c, if c is on. The caller
// holds applyMu.
func (s *Server) restart(c config.OpenVPN) error {
	s.stop()
	// An openvpn a helper left running (on Linux it outlives the helper
	// once it has dropped root, which clears the parent-death signal)
	// ends here, also when the server stays off.
	if s.killStale() {
		s.removeDev() // its interface (openvpn's own goes when it stops)
	}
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
	// The clients are named by their addresses: no other interface may
	// be on their network.
	if ifname := interfaceIn(p); ifname != "" {
		return s.fail(fmt.Errorf("openvpn: %s is already on the network %s: choose another", ifname, p))
	}
	s.local = netip.Addr{}
	if s.o.Local != nil {
		if s.local, err = s.o.Local(); err != nil {
			return s.fail(fmt.Errorf("openvpn: %w", err))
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

// removeDev removes openvpn's interface, logging trouble.
func (s *Server) removeDev() {
	if err := removeDev(); err != nil {
		s.o.Logf("%v", err)
	}
}

// Close stops the server for good.
func (s *Server) Close() {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.closed = true
	s.stop()
}

// onlyAdded: c is old with clients added at the end.
func onlyAdded(old, c config.OpenVPN) bool {
	if len(c.Clients) <= len(old.Clients) {
		return false
	}
	cut := c
	cut.Clients = c.Clients[:len(old.Clients)]
	return reflect.DeepEqual(old, cut)
}

// addClients writes the files of c's clients from index from on, while
// openvpn runs.
func (s *Server) addClients(c *config.OpenVPN, from int) error {
	p, err := c.OpenVPNNet()
	if err != nil {
		return err
	}
	ccd := filepath.Join(s.o.RunDir, "ccd")
	for _, cl := range c.Clients[from:] {
		if err := writeCCD(ccd, cl, p); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conf = *c
	for _, cl := range c.Clients[from:] {
		if a, err := netip.ParseAddr(cl.Address); err == nil {
			s.names[a] = cl.Name
		}
	}
	return nil
}

// writeCCD writes a client's file: its fixed address. openvpn reads it
// when the client connects, so it appears whole (renamed into place).
func writeCCD(ccd string, cl config.OpenVPNClient, p netip.Prefix) error {
	mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
	tmp := filepath.Join(ccd, "."+cl.CN+".tmp")
	if err := os.WriteFile(tmp, []byte("ifconfig-push "+cl.Address+" "+mask+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(ccd, cl.CN))
}

// pidFile holds the pid of the openvpn the helper runs, with what
// tells that process apart from a later one with the same pid
// (procID): one left by a helper that ended without stopping it is
// ended at the next start.
func (s *Server) pidFile() string { return filepath.Join(s.o.Dir, "openvpn.pid") }

func (s *Server) writePid(pid int) {
	id := procID(pid)
	if id == "" {
		return // cannot be told apart later: not killed then
	}
	os.WriteFile(s.pidFile(), []byte(strconv.Itoa(pid)+"\n"+id+"\n"), 0o600)
}

// killStale ends the openvpn named by the pid file, if that very
// process still runs, and says whether it did.
func (s *Server) killStale() bool {
	b, err := os.ReadFile(s.pidFile())
	if err != nil {
		return false
	}
	os.Remove(s.pidFile())
	pidText, id, ok := strings.Cut(strings.TrimSpace(string(b)), "\n")
	pid, err := strconv.Atoi(pidText)
	if !ok || err != nil || pid <= 0 || id == "" || procID(pid) != id {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	s.o.Logf("openvpn: ending the openvpn (%d) left from before", pid)
	p.Kill()
	for i := 0; i < 50 && procID(pid) == id; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	return true
}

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
	if s.o.RunDir != s.o.Dir {
		if err := trustDir(s.o.RunDir); err != nil {
			return "", err
		}
	}
	ccd := filepath.Join(s.o.RunDir, "ccd")
	// Made again each time: a removed client's file goes with it.
	if err := os.RemoveAll(ccd); err != nil {
		return "", err
	}
	if err := os.Mkdir(ccd, 0o755); err != nil {
		return "", err
	}
	if err := os.Chmod(ccd, 0o755); err != nil {
		return "", err
	}
	p, _ := c.OpenVPNNet()
	for _, cl := range c.Clients {
		if err := writeCCD(ccd, cl, p); err != nil {
			return "", err
		}
	}
	user, group := dropTo()
	text := ServerConf(c, ServerConfOptions{
		Dev: devLines(c), CCD: ccd, Status: filepath.Join(s.o.RunDir, "status"),
		DNS: s.o.DNS, User: user, Group: group, Mark: s.o.Mark,
		Local: s.local, Multihome: multihome(),
	})
	path := filepath.Join(s.o.Dir, "server.conf")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// multihome is the option by which a UDP server answers from the address
// the client sent to, not from the one the system would pick: a client
// takes no answer from another. On macOS it also answers through the
// interface the packet came by, or the answers to clients outside the
// local networks would follow the capture's routes. (macOS picks the
// interface by the source address only while it does not forward, which
// it does for this server: xnu ip_output.c, in_selectsrcif.) Windows'
// openvpn does not have it.
func multihome() string {
	switch runtime.GOOS {
	case "linux":
		return "multihome"
	case "darwin":
		return "multihome same-interface"
	}
	return ""
}

// devLines are the interface lines per system.
func devLines(c *config.OpenVPN) string {
	switch runtime.GOOS {
	case "linux":
		// Without data channel offload: openvpn uses the tun the
		// helper made (offload would make an interface of its own,
		// forwarding as the system's default says, and keep it when
		// openvpn is killed).
		// openvpn 2.5 (Ubuntu 22.04's) has neither offload nor the
		// option: it is ignored there.
		return devLine() + "\ndev-type tun\nignore-unknown-option disable-dco\ndisable-dco"
	case "windows":
		if c.TCP {
			// Data channel offload serves UDP servers only
			// (ovpn-dco-win's README): TAP-Windows6 then.
			return "dev tun\ndisable-dco\nwindows-driver tap-windows6"
		}
		// Offload checks each client's source address against its own
		// (ovpn-dco-win socket.cpp, "Reverse Path Filtering") and drops
		// IPv6 of clients that have no IPv6 address, as here.
		return "dev tun"
	}
	return devLine() + "\ndev-type tun"
}

// blockedV6 is the IPv6 address clients are given so that their IPv6
// goes into the tunnel, where the server refuses it (block-ipv6, as the
// openvpn manual's example): it does not go around the policies.
const blockedV6 = "fd53:6e61:6b65::2/64 fd53:6e61:6b65::1"

// ServerConfOptions are the parts of the configuration that depend on
// the computer.
type ServerConfOptions struct {
	Dev, CCD, Status string
	DNS              netip.Addr
	User, Group      string
	Mark             uint32
	// Local is the address to listen on (none: all), Multihome the
	// line for a UDP server that listens on all (multihome).
	Local     netip.Addr
	Multihome string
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
push "redirect-gateway def1 ipv6"
push "ifconfig-ipv6 %s"
push "block-ipv6"
block-ipv6
push "block-outside-dns"
`, o.Dev, proto, port, p.Addr(), net.IP(net.CIDRMask(p.Bits(), 32)), esc(o.CCD), blockedV6)
	if !c.TCP {
		// UDP clients are told when the server stops, so they connect
		// again at once.
		b.WriteString("explicit-exit-notify 1\n")
		if o.Multihome != "" {
			b.WriteString(o.Multihome + "\n")
		}
	}
	if o.Local.IsValid() {
		fmt.Fprintf(&b, "local %s\n", o.Local)
	}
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
	if o.Mark != 0 {
		fmt.Fprintf(&b, "mark %d\n", o.Mark)
	}
	if o.User != "" {
		fmt.Fprintf(&b, "user %s\n", o.User)
	}
	if o.Group != "" {
		fmt.Fprintf(&b, "group %s\n", o.Group)
	}
	b.WriteString(inline(c.CA, c.Cert, c.Key, c.TLSCrypt))
	return b.String()
}

// run keeps openvpn running until ctx ends, and forwards its interface.
func (s *Server) run(ctx context.Context, done chan struct{}, bin, conf string, self netip.Addr) {
	defer close(done)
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

// once runs openvpn until it exits or ctx ends, or its clients cannot
// be forwarded into the policies.
func (s *Server) once(ctx context.Context, bin, conf string, self netip.Addr) (err error) {
	if err := prepareDev(); err != nil {
		return err
	}
	defer s.removeDev()
	// As in Apply, again at each start: openvpn's own interface is new
	// (no address yet), gone or down now.
	s.mu.Lock()
	p := s.net
	s.mu.Unlock()
	if n := interfaceIn(p); n != "" {
		return fmt.Errorf("openvpn: %s is on the clients' network %s", n, p)
	}
	ch := newChild(bin, conf)
	defer ch.release()
	cmd := ch.cmd
	cmd.Dir = s.o.Dir
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	startErr, exited := make(chan error, 1), make(chan error, 1)
	go func() {
		// Never unlocked: this thread ends with this goroutine, after
		// openvpn (Linux sends openvpn its parent-death signal when the
		// thread that started it ends).
		runtime.LockOSThread()
		if err := cmd.Start(); err != nil {
			startErr <- err
			return
		}
		startErr <- nil
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for sc.Scan() {
			s.o.Logf("openvpn: %s", sc.Text())
		}
		io.Copy(io.Discard, out) // a line too long: openvpn must not block
		exited <- cmd.Wait()
	}()
	if err := <-startErr; err != nil {
		return fmt.Errorf("start openvpn: %w", err)
	}
	s.writePid(cmd.Process.Pid)
	defer os.Remove(s.pidFile())
	stop := func() {
		ch.terminate()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	}
	defer s.unforward()
	if err := ch.started(); err != nil {
		stop()
		return err
	}
	// Often until the interface is there, then now and then.
	every := 100 * time.Millisecond
	timer := time.NewTimer(every)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			stop()
			return ctx.Err()
		case err := <-exited:
			if err == nil {
				err = errors.New("openvpn stopped")
			}
			return fmt.Errorf("openvpn: %w", err)
		case <-timer.C:
			up, err := s.look(self)
			if err != nil {
				stop()
				return err
			}
			if up {
				every = lookEvery
			}
			timer.Reset(every)
		}
	}
}

// lookEvery is how often the forwarding is put back (as gateway mode's).
const lookEvery = 5 * time.Second

// unforward stops forwarding openvpn's interface.
func (s *Server) unforward() {
	s.mu.Lock()
	// Also after a failed Forward: the hub may keep the set it could
	// not apply.
	forwarded := s.tried || s.ifname != ""
	s.ifname, s.running, s.tried = "", false, false
	s.mu.Unlock()
	if forwarded {
		if err := s.o.Forward("", nil); err != nil {
			s.o.Logf("openvpn: %v", err)
		}
	}
}

// look finds openvpn's interface by the server's address and keeps it
// forwarded (again each time: forwarding puts back what changed). An
// error stops openvpn: its clients are not left unforwarded or
// forwarded elsewhere.
func (s *Server) look(self netip.Addr) (bool, error) {
	s.mu.Lock()
	p, old := s.net, s.ifname
	s.mu.Unlock()
	ifname, other := interfaceWith(self, p, old)
	if other != "" {
		// Another interface came onto the clients' network (or came
		// up): replies to clients could leave there. (openvpn's own
		// holds only the server's address.)
		return false, fmt.Errorf("openvpn: %s is on the clients' network %s", other, p)
	}
	if ifname == "" {
		if old != "" {
			return false, errors.New("openvpn: its interface went away")
		}
		return false, nil
	}
	if !ownInterface(ifname) || old != "" && old != ifname {
		return false, fmt.Errorf("openvpn: %s has the server's address %s", ifname, self)
	}
	s.mu.Lock()
	s.tried = true
	s.mu.Unlock()
	if err := s.o.Forward(ifname, []netip.Prefix{p}); err != nil {
		return false, fmt.Errorf("openvpn: %w", err)
	}
	s.mu.Lock()
	if old != ifname {
		s.o.Logf("openvpn: clients on %s", ifname)
	}
	s.ifname, s.running, s.err = ifname, true, ""
	s.mu.Unlock()
	return true, nil
}

// counts: ifc's addresses are in use. On Windows an adapter keeps the
// address openvpn gave it (netsh, store=active) when openvpn is killed
// with the helper; it is down then, and openvpn sets the address again
// when it starts.
func counts(ifc net.Interface) bool {
	return runtime.GOOS != "windows" || ifc.Flags&net.FlagUp != 0
}

// interfaceIn is an interface with an address in p ("": none).
func interfaceIn(p netip.Prefix) string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifs {
		if !counts(ifc) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, x := range addrs {
			if a, err := netip.ParsePrefix(x.String()); err == nil && p.Contains(a.Addr().Unmap()) {
				return ifc.Name
			}
		}
	}
	return ""
}

// interfaceWith is the interface that has address a ("": none;
// prefer if it has it), and another that has an address in p ("":
// none).
func interfaceWith(a netip.Addr, p netip.Prefix, prefer string) (own, other string) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, ifc := range ifs {
		if !counts(ifc) {
			continue
		}
		addrs, _ := ifc.Addrs()
		has, in := false, false
		for _, x := range addrs {
			if q, err := netip.ParsePrefix(x.String()); err == nil {
				has = has || q.Addr() == a
				in = in || p.Contains(q.Addr().Unmap())
			}
		}
		switch {
		case has && (own == "" || ifc.Name == prefer):
			if own != "" {
				other = own
			}
			own = ifc.Name
		case in || has:
			other = ifc.Name
		}
	}
	return own, other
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
