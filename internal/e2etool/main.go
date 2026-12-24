// e2etool is the far side and the "programs" of the Linux end-to-end
// test (test/e2e-linux.sh).
//
//	e2etool serve <listen-ip> <server-private-key> <client-public-key> [wireguard-port]
//	    TCP <ip>:8080 answers "direct <peer address>";
//	    UDP <ip>:53 answers A lookups from a fixed table;
//	    WireGuard on <ip>:51820, inside it 10.9.0.1:80 answers "tunnel <peer address>".
//	    With a port, WireGuard listens there; 0 takes any free port. The
//	    line "wireguard-port <n>", printed before "ready", names it.
//	e2etool get <ip:port>          print what a TCP server says
//	e2etool wg <file> <ip:port>... print what TCP servers say through the
//	    WireGuard configuration in file (a client of the helper's server)
//	e2etool connect <ip:port>      print "connected" when a TCP connection opens
//	e2etool lookup <server> <name> print the name's first address
//	e2etool keys                   print two key pairs
//	e2etool router <ip:port> [hide]  a stand-in for the home router's snake API
//	e2etool lan-device ... / dev <control> <path>  stand-in devices for
//	    gateway mode on Windows (lan_windows.go)
//	e2etool api <socket> <METHOD> <path> [body]  ask the helper's API (a unix
//	    socket, on Windows a named pipe) and print the answer
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/router/routertest"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey/snakeytest"
	"github.com/irisariuan/snake-core/wg"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var table = map[string]string{
	"tunnel.test.":  "10.9.0.1",
	"direct.test.":  "10.0.0.1",
	"blocked.test.": "10.0.0.1",
	"wg.test.":      "10.0.0.1", // the WireGuard server, by name
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "procs":
		procs()
	case "api":
		body := ""
		if len(os.Args) > 5 {
			body = os.Args[5]
		}
		// @file: the body is the file's (quotes survive no shell).
		if f, ok := strings.CutPrefix(body, "@"); ok {
			b, err := os.ReadFile(f)
			must(err)
			body = string(b)
		}
		cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialAPI(ctx, os.Args[2]) }}}
		req, err := http.NewRequest(os.Args[3], "http://snake"+os.Args[4], strings.NewReader(body))
		must(err)
		resp, err := cl.Do(req)
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
		io.Copy(os.Stdout, resp.Body)
	case "keys":
		for i := 0; i < 2; i++ {
			k, _ := ecdh.X25519().GenerateKey(rand.Reader)
			fmt.Println(base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()))
		}
	case "get":
		c, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		fmt.Println(string(b))
	case "wg":
		conf, err := os.ReadFile(os.Args[2])
		must(err)
		tun, err := wg.Open(context.Background(), string(conf), wg.Options{})
		must(err)
		for _, dst := range os.Args[3:] {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			c, err := tun.DialContext(ctx, "tcp", dst)
			cancel()
			if err != nil {
				fmt.Println("ERROR", err)
				continue
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			b, _ := io.ReadAll(c)
			c.Close()
			fmt.Println(string(b))
		}
	case "spawn":
		// Runs another program and passes on what it prints: a parent
		// process for the children: app rules.
		out, _ := exec.Command(os.Args[2], os.Args[3:]...).CombinedOutput()
		os.Stdout.Write(out)
	case "connect":
		c, err := net.DialTimeout("tcp", os.Args[2], 8*time.Second)
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
		c.Close()
		fmt.Println("connected")
	case "udp-log":
		// Prints every datagram sent to any address of this computer:
		// udp-log <port>.
		pc, err := net.ListenPacket("udp", ":"+os.Args[2])
		must(err)
		b := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(b)
			must(err)
			fmt.Println(string(b[:n]))
		}
	case "udp-say":
		// Sends one datagram: udp-say <address:port> <text>.
		c, err := net.Dial("udp", os.Args[2])
		must(err)
		_, err = c.Write([]byte(os.Args[3]))
		must(err)
	case "hello":
		// A service that says hello: hello <address:port>.
		ln, err := net.Listen("tcp", os.Args[2])
		must(err)
		for {
			c, err := ln.Accept()
			must(err)
			io.WriteString(c, "hello")
			c.Close()
		}
	case "lookup":
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", os.Args[2]+":53")
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ips, err := r.LookupIP(ctx, "ip4", os.Args[3])
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
		fmt.Println(ips[0])
	case "phone":
		phone(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6])
	case "snakey":
		// A snakey server in memory. Prints its invite, then lets in
		// the devices in the file, one per line: a pin, then its Mamba
		// key if it has one (Mamba and Cobra use it). Read again every
		// 200 ms: the test plays the server's owner.
		host := "127.0.0.1"
		if len(os.Args) > 3 {
			host = os.Args[3]
		}
		srv, err := snakeytest.StartAt(host)
		must(err)
		fmt.Println("invite", srv.Invite)
		fmt.Println("ready")
		for last := ""; ; time.Sleep(200 * time.Millisecond) {
			b, _ := os.ReadFile(os.Args[2])
			if string(b) != last {
				last = string(b)
				var pins []string
				for _, line := range strings.Split(last, "\n") {
					f := strings.Fields(line)
					if len(f) == 0 {
						continue
					}
					pins = append(pins, f[0])
					if len(f) > 1 {
						must(srv.AllowMamba(f[0], f[1]))
					}
				}
				must(srv.Allow(pins...))
				fmt.Println("allowed", len(pins))
			}
		}
	case "snakey-add":
		// What the app does with an invite: the helper makes the
		// device's key (import), then the tunnel and a policy for the
		// server's network are saved. Prints the device's pin.
		addSnakey(os.Args[2], os.Args[3])
	case "serve":
		port := "51820"
		if len(os.Args) > 5 {
			port = os.Args[5]
		}
		serve(os.Args[2], os.Args[3], os.Args[4], port)
	case "lan-device":
		// Stand-ins for other computers on this one's networks
		// (Windows only, lan_windows.go).
		lanDevices(os.Args[2], os.Args[3:])
	case "wfp-delete":
		wfpDelete(os.Args[2])
	case "dev":
		// Ask lan-device: dev <control> <path>.
		devGet(os.Args[2], os.Args[3])
	case "echo":
		// A TCP echo server: echo <address:port>.
		echoServer(os.Args[2])
	case "ovpn-echo":
		// An OpenVPN tunnel from a profile file, then an echo through
		// it: ovpn-echo <profile> <user> <password> <address:port>.
		ovpnEcho(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	case "router":
		// A stand-in for the home router's snake API. Prints its key,
		// then every connection a client registers.
		f, err := routertest.StartAt(os.Args[2], router.Info{Version: "e2e", Flows: true, FlowSeconds: 30,
			Policies: []router.Policy{{ID: 4, Name: "Tokyo apps", Tag: 27, Tunnels: []string{"wgc1"}}}})
		must(err)
		f.HideDSCP(len(os.Args) > 3 && os.Args[3] == "hide")
		fmt.Println("key", f.PublicKey())
		fmt.Println("ready")
		for seen := 0; ; time.Sleep(100 * time.Millisecond) {
			fl := f.Flows()
			for _, x := range fl[seen:] {
				fmt.Printf("flow policy=%d %s from=%s port=%d dst=%s\n", x.Policy, x.Proto, x.From, x.Port, x.Dst)
			}
			seen = len(fl)
		}
	}
}

// listenWG makes the device, which must be up, listen on the port and
// returns it. Port 0 stands for any free port: the system names one,
// and when the device cannot open it after all (another program was
// quicker), the next one is tried.
func listenWG(dev *device.Device, wgPort string) int {
	want, err := strconv.ParseUint(wgPort, 10, 16)
	if err != nil {
		must(fmt.Errorf("wireguard port %q: %w", wgPort, err))
	}
	if want != 0 {
		must(dev.IpcSet(fmt.Sprintf("listen_port=%d\n", want)))
		return int(want)
	}
	for try := 1; ; try++ {
		pc, err := net.ListenPacket("udp4", ":0")
		must(err)
		port := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		err = dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port))
		if err == nil {
			return port
		}
		if try == 20 {
			must(fmt.Errorf("no free WireGuard port in %d tries, last %d: %w", try, port, err))
		}
	}
}

func hexKey(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return hex.EncodeToString(b)
}

func serve(ip, priv, peerPub, wgPort string) {
	ln, err := net.Listen("tcp", ip+":8080")
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "direct "+c.RemoteAddr().(*net.TCPAddr).IP.String())
			c.Close()
		}
	}()
	pc, err := net.ListenPacket("udp", ip+":53")
	must(err)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if a, ok := table[strings.ToLower(q.Name.String())]; ok && q.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: netip.MustParseAddr(a).As4()})
			}
			out, _ := b.Finish()
			pc.WriteTo(out, addr)
		}
	}()
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420)
	must(err)
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg-server "))
	must(dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=10.9.0.2/32\n", hexKey(priv), hexKey(peerPub))))
	// Up first: only a device that is up opens its socket when the
	// port is set, and so only then says that it could not. Up itself
	// opens a socket on a port the system chooses, which can fail when
	// the IPv6 side of that port is taken: try again then.
	for try := 1; ; try++ {
		err = dev.Up()
		if err == nil || try == 20 {
			break
		}
	}
	must(err)
	fmt.Println("wireguard-port", listenWG(dev, wgPort))
	tl, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:80"))
	must(err)
	// Lookups that arrive through the tunnel get the same table.
	upc, err := tnet.ListenUDPAddrPort(netip.MustParseAddrPort("10.9.0.1:53"))
	must(err)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := upc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, _ := p.Question()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if a, ok := table[strings.ToLower(q.Name.String())]; ok && q.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: netip.MustParseAddr(a).As4()})
			}
			out, _ := b.Finish()
			upc.WriteTo(out, addr)
			fmt.Println("dns-via-tunnel", q.Name.String())
		}
	}()
	fmt.Println("ready")
	for {
		c, err := tl.Accept()
		if err != nil {
			return
		}
		io.WriteString(c, "tunnel "+c.RemoteAddr().String())
		c.Close()
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2etool:", err)
		os.Exit(1)
	}
}

func addSnakey(socket, invite string) {
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}
	call := func(method, path string, in, out any) {
		body, _ := json.Marshal(in)
		req, _ := http.NewRequest(method, "http://snake"+path, bytes.NewReader(body))
		resp, err := hc.Do(req)
		must(err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			fmt.Println("ERROR", method, path, resp.StatusCode, string(b))
			os.Exit(1)
		}
		if out != nil {
			must(json.Unmarshal(b, out))
		}
	}
	var made struct {
		Conf, Pin string
		MambaKey  string `json:"mamba_key"`
	}
	call("POST", "/v1/snakey/import", map[string]string{"invite": invite, "name": "e2e"}, &made)
	var cfg config.Config
	call("GET", "/v1/config", nil, &cfg)
	cfg.Tunnels = append(cfg.Tunnels, config.Tunnel{ID: "snk", Name: "Snakey", Type: config.TypeSnakey, Enabled: true, Conf: made.Conf})
	cfg.Policies = append(cfg.Policies, config.Policy{ID: 9, Name: "snakey network", Enabled: true,
		Tunnels: []string{"snk"}, KillSwitch: config.Ptr(true), CIDRs: []string{"10.99.0.0/24"}})
	call("PUT", "/v1/config", cfg, nil)
	// The pin, then the Mamba key when there is one: what the
	// server's owner adds (snakey device add pairs them the same way).
	fmt.Println(strings.TrimSpace(made.Pin + " " + made.MambaKey))
}
