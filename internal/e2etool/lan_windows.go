//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// lanDevices stands in for other computers on networks of this one, for
// gateway mode's test on Windows (test/e2e-windows.ps1), where there
// are no network namespaces: each is a Wintun adapter of its own (the
// network, with this computer's address hostAddr on it) and a userspace
// network stack behind it (the computer there, at stackAddr).
//
//	lan-device <control ip:port> {<adapter> <hostAddr/bits> <stackAddr>}...
//
// The first is the device that uses this computer as its gateway; the
// others answer TCP on port 80 with "far <peer address>". The device
// is told what to do over HTTP on the control address:
//
//	/connect?to=ip:port   "connected" once a TCP connection opens
//	/get?to=ip:port       what a TCP server says
//	/lookup?server=ip&name=n  the name's first IPv4 address
//
// Failures answer "ERROR ..." (dev prints "CONTROL-FAILED ..." when
// lan-device cannot be asked). It prints "ready" once all are up.
func lanDevices(ctl string, specs []string) {
	if len(specs) == 0 || len(specs)%3 != 0 {
		fmt.Fprintln(os.Stderr, "lan-device <control> {<adapter> <host/bits> <stack>}...")
		os.Exit(2)
	}
	tun.WintunTunnelType = "SnakeTest"
	var dev *netstack.Net
	for i := 0; i < len(specs); i += 3 {
		host := netip.MustParsePrefix(specs[i+1])
		stackAddr := netip.MustParseAddr(specs[i+2])
		ad, err := tun.CreateTUN(specs[i], 1420)
		must(err)
		luid := winipcfg.LUID(ad.(*tun.NativeTun).LUID())
		must(luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{host}))
		st, nst, err := netstack.CreateNetTUN([]netip.Addr{stackAddr}, nil, 1420)
		must(err)
		go pump(ad, st)
		go pump(st, ad)
		if i == 0 {
			dev = nst
			continue
		}
		l, err := nst.ListenTCPAddrPort(netip.AddrPortFrom(stackAddr, 80))
		must(err)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				fmt.Fprintf(c, "far %s", c.RemoteAddr().(*net.TCPAddr).IP)
				c.Close()
			}
		}()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/connect", func(w http.ResponseWriter, r *http.Request) {
		c, err := dialFrom(dev, r.URL.Query().Get("to"))
		if err != nil {
			fmt.Fprintln(w, "ERROR", err)
			return
		}
		c.Close()
		fmt.Fprintln(w, "connected")
	})
	mux.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		c, err := dialFrom(dev, r.URL.Query().Get("to"))
		if err != nil {
			fmt.Fprintln(w, "ERROR", err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		fmt.Fprintln(w, string(b))
	})
	mux.HandleFunc("/lookup", func(w http.ResponseWriter, r *http.Request) {
		server := r.URL.Query().Get("server")
		res := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			a, err := netip.ParseAddr(server)
			if err != nil {
				return nil, err
			}
			return dev.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(a, 53))
		}}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		ips, err := res.LookupIP(ctx, "ip4", r.URL.Query().Get("name"))
		if err != nil {
			fmt.Fprintln(w, "ERROR", err)
			return
		}
		fmt.Fprintln(w, ips[0])
	})
	l, err := net.Listen("tcp", ctl)
	must(err)
	fmt.Println("ready")
	must(http.Serve(l, mux))
}

func dialFrom(n *netstack.Net, to string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(to)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return n.DialContextTCPAddrPort(ctx, ap)
}

// pump copies packets from one device to the other.
func pump(from, to tun.Device) {
	const off = 16
	n := from.BatchSize()
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, off+65535)
	}
	sizes := make([]int, n)
	for {
		k, err := from.Read(bufs, sizes, off)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read:", err)
			return
		}
		out := make([][]byte, 0, k)
		for i := 0; i < k; i++ {
			if sizes[i] > 0 {
				out = append(out, bufs[i][:off+sizes[i]])
			}
		}
		if len(out) > 0 {
			to.Write(out, off)
		}
	}
}

// devGet asks lan-device's control address: dev <control> <path>.
func devGet(ctl, path string) {
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get("http://" + ctl + path)
	if err != nil {
		// Not "ERROR": the test counts that as the device refused.
		fmt.Println("CONTROL-FAILED", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	os.Stdout.Write(b)
}
