//go:build openvpn3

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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/ovpn"
	"github.com/irisariuan/snake-core/shared/config"
)

// The real openvpn program as this package's server, the OpenVPN 3
// library as the client: a profile from AddClient connects, the client
// gets its fixed address and reaches the server's, the interface is
// handed to forwarding, the status names it; a removed client is
// refused.
func TestRealServer(t *testing.T) {
	bin, err := Find()
	root := os.Geteuid() == 0
	if runtime.GOOS == "windows" {
		root = testProgram != "" // CI's account is an administrator
	}
	if err != nil || !root {
		if testProgram != "" {
			// CI asked for this test: a skip would pass unseen.
			t.Fatalf("SNAKE_TEST_OPENVPN is set but the test cannot run (root: %v, %v)", root, err)
		}
		t.Skip("needs root and the openvpn program")
	}
	var c config.OpenVPN
	if _, err := Fill(&c); err != nil {
		t.Fatal(err)
	}
	c.On, c.Network = true, "10.231.7.0/24"
	l, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	c.Port = l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	profile, err := AddClient(&c, "phone", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_, err = AddClient(&c, "tablet", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var forwarded []string
	var logs []string
	dir := t.TempDir()
	// openvpn reads the clients' files as nobody: a folder it can reach
	// (t.TempDir's are private).
	run, err := os.MkdirTemp("", "snakeovpn")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(run)
	os.Chmod(run, 0o755)
	var refuse bool
	runDir := run + "/run"
	if runtime.GOOS == "windows" {
		runDir = "" // no user to drop to there
	}
	s := New(Options{Binary: bin, Dir: dir + "/priv", RunDir: runDir,
		Forward: func(ifname string, nets []netip.Prefix) error {
			mu.Lock()
			defer mu.Unlock()
			if refuse && ifname != "" {
				return errors.New("refused by the test")
			}
			if len(forwarded) == 0 || forwarded[len(forwarded)-1] != ifname {
				forwarded = append(forwarded, ifname)
			}
			if ifname != "" && (len(nets) != 1 || nets[0] != netip.MustParsePrefix("10.231.7.0/24")) {
				t.Errorf("forward %s %v", ifname, nets)
			}
			return nil
		},
		DNS: netip.MustParseAddr("198.18.0.2"),
		Logf: func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			mu.Unlock()
		}})
	defer func() {
		s.Close()
		if runtime.GOOS == "linux" {
			exec.Command("ip", "link", "del", "snakeovpn").Run()
		}
		if t.Failed() {
			mu.Lock()
			t.Logf("server log:\n%s", strings.Join(logs, "\n"))
			mu.Unlock()
		}
	}()
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "running", func() bool { return s.Status().Running })
	if runtime.GOOS == "linux" {
		// Nothing routes the clients but the helper's forwarding.
		if b, _ := os.ReadFile("/proc/sys/net/ipv4/conf/snakeovpn/forwarding"); strings.TrimSpace(string(b)) != "0" {
			t.Errorf("snakeovpn forwarding %q before the helper forwards it", b)
		}
	}
	pid, _ := os.ReadFile(dir + "/priv/openvpn.pid")
	if n, ok := s.Device(netip.MustParseAddr("10.231.7.2")); !ok || n != "phone" {
		t.Errorf("device 10.231.7.2: %q %v", n, ok)
	}
	if !s.Has(netip.MustParseAddr("10.231.7.77")) || s.Has(netip.MustParseAddr("10.231.8.1")) {
		t.Error("Has")
	}

	if runtime.GOOS == "windows" {
		// The client's connection comes in by a network Windows does not
		// know (a public one for its firewall).
		ps := func(cmd string) *exec.Cmd { return exec.Command("powershell", "-NoProfile", "-Command", cmd) }
		if out, err := ps("New-NetFirewallRule -DisplayName snake-ovpnsrv-test -Direction Inbound -Action Allow -InterfaceAlias '" + s.Status().Interface + "'").CombinedOutput(); err != nil {
			t.Fatalf("firewall: %v: %s", err, out)
		}
		defer ps("Remove-NetFirewallRule -DisplayName snake-ovpnsrv-test").Run()
	}
	// (Windows first checks that no one else has a new address.)
	var ln net.Listener
	waitFor(t, "the server's address", func() bool {
		ln, err = net.Listen("tcp", "10.231.7.1:0")
		return err == nil
	})
	defer ln.Close()
	go func() {
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(cn, "from %s\n", cn.RemoteAddr().(*net.TCPAddr).IP)
			cn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	tun, err := ovpn.Open(ctx, profile, ovpn.Options{Logf: t.Logf})
	cancel()
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if got := tun.DNS(); len(got) != 1 || got[0] != netip.MustParseAddr("198.18.0.2") {
		t.Errorf("pushed DNS %v", got)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	conn, err := tun.DialContext(ctx, "tcp", ln.Addr().String())
	cancel()
	if err != nil {
		tun.Close()
		t.Fatalf("dial through the tunnel: %v", err)
	}
	line, _ := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if strings.TrimSpace(line) != "from 10.231.7.2" {
		t.Errorf("server saw %q, want the fixed address", line)
	}
	waitFor(t, "status names the client", func() bool {
		st := s.Status()
		return len(st.Connected) == 1 && st.Connected[0].Name == "phone" && knownFrom(s, st.Connected[0].From)
	})
	tun.Close()
	mu.Lock()
	if len(forwarded) == 0 || forwarded[0] != s.Status().Interface || forwarded[0] == "" {
		t.Errorf("forwarded %v, interface %q", forwarded, s.Status().Interface)
	}
	mu.Unlock()

	// Added: no restart, and the new client gets in.
	profile2, err := AddClient(&c, "laptop", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(dir + "/priv/openvpn.pid"); string(now) != string(pid) || len(pid) == 0 && runtime.GOOS != "windows" { // which has none
		t.Errorf("openvpn restarted for an added client: %q -> %q", pid, now)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	tun3, err := ovpn.Open(ctx, profile2, ovpn.Options{Logf: t.Logf})
	cancel()
	if err != nil {
		t.Fatalf("added client: %v", err)
	}
	tun3.Close()

	// Removed: the same profile is refused.
	c.Clients = c.Clients[1:]
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "running again", func() bool { return s.Status().Running })
	ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
	tun2, err := ovpn.Open(ctx, profile, ovpn.Options{Logf: t.Logf})
	cancel()
	if err == nil {
		tun2.Close()
		t.Fatal("a removed client connected")
	}

	// Forwarding fails: openvpn stops (no client is left outside the
	// policies), and starts again once it works.
	mu.Lock()
	refuse = true
	mu.Unlock()
	waitFor(t, "stopped when forwarding fails", func() bool { return !s.Status().Running && s.Status().Error != "" })
	if _, err := os.Stat(dir + "/priv/openvpn.pid"); err == nil {
		t.Error("openvpn still runs after forwarding failed")
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	waitFor(t, "running after forwarding works again", func() bool { return s.Status().Running })

	// Off: forwarding stops.
	c.On = false
	s.Apply(c)
	mu.Lock()
	last := forwarded[len(forwarded)-1]
	mu.Unlock()
	if last != "" || s.Status().Running {
		t.Errorf("after off: forwarded %q, status %+v", last, s.Status())
	}
	if runtime.GOOS == "linux" {
		if _, err := net.InterfaceByName("snakeovpn"); err == nil {
			t.Error("snakeovpn is left after off")
		}
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", what)
}

// knownFrom: from is a client's own address, not the relay's for it.
func knownFrom(s *Server, from string) bool {
	s.mu.Lock()
	r := s.relay
	s.mu.Unlock()
	if r == nil {
		return strings.HasPrefix(from, "127.0.0.1:")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, client := range r.from {
		if client == from {
			return true
		}
	}
	return false
}
