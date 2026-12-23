//go:build openvpn3

package ovpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A real OpenVPN server (the openvpn program, as root, on this
// machine) and this package as its client: certificates, tls-crypt,
// pushed address, route and resolver, then TCP and UDP through the
// tunnel to a listener on the server's tunnel address.
func TestAgainstOpenVPNServer(t *testing.T) {
	bin, err := exec.LookPath("openvpn")
	windows := runtime.GOOS == "windows"
	if windows && err != nil {
		// The installer's place; it is not on PATH right after installing.
		bin = `C:\Program Files\OpenVPN\bin\openvpn.exe`
		_, err = os.Stat(bin)
	}
	if err != nil || (!windows && os.Geteuid() != 0) {
		t.Skip("needs root (an administrator) and the openvpn program")
	}
	dir := t.TempDir()
	ca, caKey := cert(t, "test ca", nil, nil, true, false)
	srv, srvKey := cert(t, "server", ca, caKey, false, true)
	cli, cliKey := cert(t, "client", ca, caKey, false, false)
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tc := filepath.Join(dir, "tc.key")
	if out, err := exec.Command(bin, "--genkey", "tls-crypt", tc).CombinedOutput(); err != nil {
		t.Fatalf("genkey: %v %s", err, out)
	}
	tcKey, _ := os.ReadFile(tc)
	port := freeUDPPort(t)
	// Linux names the server's interface; macOS only has utunN.
	// A name of this run's own: the server is killed at the end, and
	// with kernel offload its interface can outlive it.
	ifname := fmt.Sprintf("snkov%d", os.Getpid()%100000)
	dev := "dev " + ifname + "\ndev-type tun"
	if runtime.GOOS == "linux" {
		t.Cleanup(func() { exec.Command("ip", "link", "del", ifname).Run() })
	}
	if runtime.GOOS == "darwin" {
		dev = "dev utun\ndev-type tun"
	}
	// A config file takes a backslash as an escape.
	esc := func(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }
	check := write("check.sh", "#!/bin/sh\n[ \"$(sed -n 1p \"$1\")\" = alice ] && [ \"$(sed -n 2p \"$1\")\" = secret ]\n")
	if windows {
		// The server uses a TAP-Windows adapter (it may run as an
		// ordinary administrator with it), named by SNAKE_TEST_TAP.
		dev = "dev tun\ndisable-dco"
		if node := os.Getenv("SNAKE_TEST_TAP"); node != "" {
			dev += "\ndev-node \"" + node + "\""
		}
		cmd := write("check.cmd", "@echo off\r\nfindstr /x /c:\"alice\" %1 >nul || exit /b 1\r\nfindstr /x /c:\"secret\" %1 >nul || exit /b 1\r\nexit /b 0\r\n")
		// The server runs a .cmd file through cmd.exe by itself.
		check = esc(cmd)
	}
	conf := write("server.conf", fmt.Sprintf(`
%s
proto udp4
local 127.0.0.1
port %d
server 10.77.0.0 255.255.255.0
topology subnet
dh none
ca %s
cert %s
key %s
tls-crypt %s
data-ciphers AES-256-GCM
auth-user-pass-verify %s via-file
script-security 2
verify-client-cert require
push "dhcp-option DNS 10.77.0.1"
push "route 10.99.0.0 255.255.255.0"
keepalive 2 10
verb 3
`, dev, port, esc(write("ca.crt", pemCert(ca))), esc(write("srv.crt", pemCert(srv))), esc(write("srv.key", pemKey(t, srvKey))), esc(tc), check))
	os.Chmod(filepath.Join(dir, "check.sh"), 0o755)
	log, _ := os.Create(filepath.Join(dir, "server.log"))
	server := exec.Command(bin, "--config", conf)
	server.Stdout, server.Stderr = log, log
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		server.Process.Kill()
		server.Wait()
		log.Close()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("server log:\n%s", b)
		}
	}()
	// The server's own tunnel address, where the test listens.
	var ln net.Listener
	// Windows takes some seconds to give the adapter its address.
	for i := 0; i < 400; i++ {
		if ln, err = net.Listen("tcp", "10.77.0.1:8080"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		b, _ := os.ReadFile(log.Name())
		t.Fatalf("server did not come up: %v\n%s", err, b)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				fmt.Fprintf(c, "hello %s\n", c.RemoteAddr().(*net.TCPAddr).IP)
				io.Copy(c, c)
			}()
		}
	}()
	pc, err := net.ListenPacket("udp", "10.77.0.1:8081")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("echo "), buf[:n]...), from)
		}
	}()

	profile := fmt.Sprintf(`client
dev tun
proto udp
remote 127.0.0.1 %d
nobind
remote-cert-tls server
auth-user-pass
data-ciphers AES-256-GCM
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
<tls-crypt>
%s</tls-crypt>
`, port, pemCert(ca), pemCert(cli), pemKey(t, cliKey), tcKey)

	var lines []string
	live := os.Getenv("SNAKE_TEST_LOG") != ""
	var onConnected atomic.Pointer[func()] // called before the tunnel sees the event
	logf := func(f string, a ...any) {
		line := fmt.Sprintf(f, a...)
		lines = append(lines, line)
		if do := onConnected.Load(); do != nil && strings.HasPrefix(line, "event CONNECTED") {
			(*do)()
		}
		if live { // as it happens: a crash would take the collected lines along
			fmt.Fprintf(os.Stderr, "client: "+f+"\n", a...)
		}
	}
	defer func() {
		if t.Failed() {
			t.Logf("client log:\n%s", strings.Join(lines, "\n"))
		}
	}()

	// Wrong password first: a clear refusal, not a hang.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	_, err = Open(ctx, profile, Options{Username: "alice", Password: "wrong", Logf: logf})
	cancel()
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "auth") {
		t.Fatalf("wrong password: got %v, want an authentication error", err)
	}
	// No credentials at all is refused before connecting.
	if _, err := Open(context.Background(), profile, Options{}); err == nil {
		t.Fatal("missing credentials accepted")
	}
	// A broken profile is refused with the library's reason.
	if _, err := Open(context.Background(), "client\nremote\n", Options{}); err == nil {
		t.Fatal("broken profile accepted")
	}

	// Given up in its first moment, before the library listens to a stop.
	for i := range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(time.Duration(i)*100*time.Microsecond, cancel)
		ended := make(chan error, 1)
		go func() {
			_, err := Open(ctx, profile, Options{Username: "alice", Password: "secret"})
			ended <- err
		}()
		select {
		case err := <-ended:
			if err == nil {
				t.Fatal("open was given up, and connected")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("open hangs after it was given up")
		}
		cancel()
	}

	protected := 0
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	tun, err := Open(ctx, profile, Options{Username: "alice", Password: "secret", Logf: logf,
		Protect: func(fd int, remote netip.Addr) error {
			protected++
			if remote != netip.MustParseAddr("127.0.0.1") {
				t.Errorf("protect: remote %v", remote)
			}
			return nil
		}})
	cancel()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	closeTun := sync.OnceFunc(tun.Close)
	defer closeTun()
	if protected == 0 {
		t.Error("the tunnel's socket was not offered for protection")
	}
	if got := tun.DNS(); len(got) != 1 || got[0] != netip.MustParseAddr("10.77.0.1") {
		t.Errorf("DNS = %v", got)
	}
	if got := fmt.Sprint(tun.Routes()); !strings.Contains(got, "10.99.0.0/24") {
		t.Errorf("routes = %v", got)
	}
	if !tun.Has(netip.MustParseAddr("10.77.0.1")) || tun.Has(netip.MustParseAddr("2001:db8::1")) {
		t.Error("Has: want IPv4 only")
	}

	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", "10.77.0.1:8080")
	if err != nil {
		b, _ := os.ReadFile(log.Name())
		t.Fatalf("dial through the tunnel: %v\nserver log:\n%s", err, b)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	hello := make([]byte, 64)
	n, _ := c.Read(hello)
	if got := strings.TrimSpace(string(hello[:n])); !strings.HasPrefix(got, "hello 10.77.0.") || got == "hello 10.77.0.1" {
		t.Fatalf("server saw %q, want the client's tunnel address", got)
	}
	// A megabyte both ways.
	big := make([]byte, 1<<20)
	rand.Read(big)
	go c.Write(big)
	back := make([]byte, len(big))
	if _, err := io.ReadFull(c, back); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if string(back) != string(big) {
		t.Fatal("echo differs")
	}

	u, err := tun.DialContext(ctx, "udp", "10.77.0.1:8081")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	u.Write([]byte("ping"))
	n, err = u.Read(hello)
	if err != nil || string(hello[:n]) != "echo ping" {
		t.Fatalf("udp: %q %v", hello[:n], err)
	}

	// After a wake-up the helper asks for a new session at once. A
	// connection opened in that moment waits for it instead of failing
	// (or going out beside the tunnel) and then works.
	tun.Reconnect()
	if !tun.Stats().Connected.IsZero() {
		t.Error("still marked connected right after Reconnect")
	}
	began := time.Now()
	c2, err := tun.DialContext(ctx, "tcp", "10.77.0.1:8080")
	if err != nil {
		t.Fatalf("dial during the reconnect: %v", err)
	}
	c2.SetDeadline(time.Now().Add(10 * time.Second))
	n, _ = c2.Read(hello)
	c2.Close()
	if !strings.HasPrefix(string(hello[:n]), "hello 10.77.0.") {
		t.Fatalf("after the reconnect the server said %q", hello[:n])
	}
	t.Logf("new session after %v", time.Since(began).Round(time.Millisecond))

	st := tun.Stats()
	if st.Connected.IsZero() || false {
		t.Errorf("stats = %+v", st)
	}

	// No network: the library stops trying; a dial waits and gives up.
	// Back online it connects again by itself.
	tun.Pause()
	time.Sleep(500 * time.Millisecond)
	if !tun.Stats().Connected.IsZero() {
		t.Error("still connected while paused")
	}
	pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
	if c, err := tun.DialContext(pctx, "tcp", "10.77.0.1:8080"); err == nil {
		c.Close()
		t.Error("a dial while paused worked")
	}
	pcancel()
	if !tun.Stats().Connected.IsZero() {
		t.Error("connected again while paused")
	}
	began = time.Now()
	tun.Resume()
	c3, err := tun.DialContext(ctx, "tcp", "10.77.0.1:8080")
	if err != nil {
		t.Fatalf("dial after Resume: %v", err)
	}
	c3.SetDeadline(time.Now().Add(10 * time.Second))
	n, _ = c3.Read(hello)
	c3.Close()
	if !strings.HasPrefix(string(hello[:n]), "hello 10.77.0.") {
		t.Fatalf("after Resume the server said %q", hello[:n])
	}
	t.Logf("connected %v after Resume", time.Since(began).Round(time.Millisecond))

	// Paused in the moment a new session comes up: the library says
	// CONNECTED once more before it handles the pause.
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	paused := make(chan struct{})
	pause := sync.OnceFunc(func() {
		tun.Pause()
		close(paused)
	})
	onConnected.Store(&pause)
	tun.Reconnect()
	select {
	case <-paused:
	case <-ctx.Done():
		t.Fatal("no new session to pause")
	}
	time.Sleep(500 * time.Millisecond)
	if !tun.Stats().Connected.IsZero() {
		t.Error("marked connected while paused")
	}
	tun.Resume()
	c4, err := tun.DialContext(ctx, "tcp", "10.77.0.1:8080")
	if err != nil {
		t.Fatalf("dial after the second Resume: %v", err)
	}
	c4.Close()
	closeTun()

	// A thread that ran a tunnel ends after the tunnel was freed (one with
	// a goroutine that is locked to it, such as package ovpnsrv's): what
	// OpenSSL kept for that thread must not lead to freed memory.
	runtime.LockOSThread() // so that another thread frees than ran it
	defer runtime.UnlockOSThread()
	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		tun, err := Open(ctx, profile, Options{Username: "alice", Password: "secret"})
		cancel()
		if err != nil {
			t.Fatalf("open again: %v", err)
		}
		var both sync.WaitGroup
		both.Go(tun.Close)
		both.Go(tun.Close) // closed twice, freed once
		both.Wait()
		endThreads()
	}
}

// endThreads ends the threads that are idle now.
func endThreads() {
	var all, locked sync.WaitGroup
	end := make(chan struct{})
	for range 30 {
		locked.Add(1)
		all.Go(func() {
			runtime.LockOSThread() // never unlocked: the thread ends too
			locked.Done()
			<-end
		})
	}
	locked.Wait()
	close(end)
	all.Wait()
	time.Sleep(50 * time.Millisecond) // they end just after
}

func freeUDPPort(t *testing.T) int {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func cert(t *testing.T, name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA, server bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	switch {
	case isCA:
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	case server:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	default:
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func pemCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func pemKey(t *testing.T, k *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
