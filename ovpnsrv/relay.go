package ovpnsrv

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// relay stands between the network and openvpn on macOS and Windows.
//
// The capture's routes there take what this computer sends to the
// Internet unless its socket names an interface. openvpn's own do not:
// its answers to clients outside the local networks would go into the
// capture and leave from another port. (openvpn 2.7's "multihome" is no
// way out: on macOS it is built without the interface part for IPv4,
// and on Windows it does not exist.) So openvpn listens on loopback
// only, and the relay answers each client from the address and through
// the interface its packet came by (IP_PKTINFO). It sees what the
// network sees: packets openvpn encrypted.
//
// Each UDP client has a loopback socket of its own, by which openvpn
// tells the clients apart.
type relay struct {
	target netip.AddrPort // openvpn
	logf   func(string, ...any)
	ln     []io.Closer // the listening sockets
	wg     sync.WaitGroup
	closed atomic.Bool

	mu    sync.Mutex
	flows map[netip.AddrPort]*flow // by client
	// waiting are the flows openvpn has not answered yet, oldest first.
	// It answers only who has the server's tls-crypt key, so these may
	// be anyone's, with made-up addresses: a new one replaces the oldest.
	waiting *list.List
	conns   map[net.Conn]bool // TCP
	from    map[uint16]string // loopback port -> client
	// second and made: how many flows were made in this second.
	second int64
	made   int
	// failed: an answer could not be sent, and it is logged.
	failed bool
}

// udpSocket is a listening socket. How answers name their interface
// differs per system (send).
type udpSocket struct {
	*net.UDPConn
	v6 bool
	mu sync.Mutex
	// macOS: the interface the socket is bound to, and the one that
	// owned was last found on.
	bound int
	owned [4]byte
	owner int
}

type flow struct {
	client netip.AddrPort
	conn   *net.UDPConn           // to openvpn
	info   atomic.Pointer[[]byte] // the control message its packets come with
	wait   *list.Element          // in relay.waiting; nil once answered
}

const (
	maxWaiting = 256
	maxFlows   = 4096
	// maxNew bounds the work a flood can make, per second (each costs
	// some 30 µs). Past it, new clients wait too: a flood of forged data
	// packets cannot be told from clients whose address changed.
	maxNew = 3000
	// waitAnswer is how long a flow waits for openvpn's first answer,
	// idleFlow how long after its last one (openvpn pings its clients
	// every 10 s: keepalive).
	waitAnswer = 30 * time.Second
	idleFlow   = 3 * time.Minute
	// maxPacket: openvpn's packets stay near the usual 1500 bytes.
	maxPacket = 9 << 10
	buffer    = 1 << 20
)

// relayed: openvpn cannot answer around the capture itself (on Linux it
// has a mark).
func relayed() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "windows" }

// freePort is a free port on loopback for openvpn. (Should another
// program take it first, openvpn fails and gets another at its next
// start.)
func freePort(tcp bool) (netip.AddrPort, error) {
	if tcp {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return netip.AddrPort{}, err
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).AddrPort(), nil
	}
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort(), nil
}

// newRelay listens on port (every address, IPv4 and IPv6) for target.
func newRelay(tcp bool, port int, target netip.AddrPort, logf func(string, ...any)) (*relay, error) {
	r := &relay{target: target, logf: logf, flows: map[netip.AddrPort]*flow{}, waiting: list.New(), conns: map[net.Conn]bool{}, from: map[uint16]string{}}
	for _, v6 := range []bool{false, true} {
		var err error
		if tcp {
			err = r.listenTCP(port, v6)
		} else {
			err = r.listenUDP(port, v6)
		}
		if err != nil && v6 { // a computer may be without IPv6
			logf("openvpn: no clients over IPv6: %v", err)
		} else if err != nil {
			r.close()
			return nil, err
		}
	}
	return r, nil
}

func family(network string, v6 bool) (string, string) {
	if v6 {
		return network + "6", "[::]"
	}
	return network + "4", "0.0.0.0"
}

func (r *relay) listenUDP(port int, v6 bool) error {
	nw, host := family("udp", v6)
	pc, err := net.ListenPacket(nw, fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return err
	}
	c := &udpSocket{UDPConn: pc.(*net.UDPConn), v6: v6}
	if err := wantPktinfo(c.UDPConn, v6); err != nil {
		c.Close()
		return err
	}
	c.SetReadBuffer(buffer)
	c.SetWriteBuffer(buffer)
	r.ln = append(r.ln, c)
	r.wg.Add(1)
	go r.serveUDP(c)
	return nil
}

func (r *relay) serveUDP(c *udpSocket) {
	defer r.wg.Done()
	buf, oob := make([]byte, 64<<10), make([]byte, 256)
	for {
		n, on, _, from, err := c.ReadMsgUDPAddrPort(buf, oob)
		if r.closed.Load() {
			return
		}
		if err != nil {
			time.Sleep(time.Millisecond) // about one packet, or passing
			continue
		}
		if f := r.flow(c, from, oob[:on], buf[:n]); f != nil {
			f.conn.Write(buf[:n])
		}
	}
}

// opens: a packet that may begin a flow: a client's first (hard reset,
// with tls-crypt's part), or data of one whose address changed (openvpn
// knows it by its peer id and checks the packet).
func opens(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	switch p[0] >> 3 { // ssl_pkt.h
	case 7, 10: // P_CONTROL_HARD_RESET_CLIENT_V2, _V3
		return len(p) >= 54
	case 9: // P_DATA_V2
		return len(p) >= 24
	}
	return false
}

// flow is the client's, new if there is none and packet may begin one
// (nil: it may not, or there is no room).
func (r *relay) flow(c *udpSocket, client netip.AddrPort, info, packet []byte) *flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.flows[client]; f != nil {
		if !bytes.Equal(*f.info.Load(), info) {
			info = bytes.Clone(info)
			f.info.Store(&info)
		}
		return f
	}
	if !opens(packet) {
		return nil
	}
	if now := time.Now().Unix(); now != r.second {
		r.second, r.made = now, 0
	}
	if r.made++; r.made > maxNew {
		return nil
	}
	if r.waiting.Len() >= maxWaiting {
		r.drop(r.waiting.Front().Value.(*flow))
	}
	if r.closed.Load() || len(r.flows) >= maxFlows {
		return nil
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.target))
	if err != nil {
		return nil
	}
	info = bytes.Clone(info)
	f := &flow{client: client, conn: conn}
	f.info.Store(&info)
	f.wait = r.waiting.PushBack(f)
	r.flows[client] = f
	r.from[localPort(conn)] = client.String()
	r.wg.Add(1)
	go r.answers(c, f)
	return f
}

// answers passes openvpn's packets for one client on.
func (r *relay) answers(c *udpSocket, f *flow) {
	defer r.wg.Done()
	defer func() {
		r.mu.Lock()
		r.drop(f)
		r.mu.Unlock()
	}()
	buf := make([]byte, maxPacket)
	f.conn.SetReadDeadline(time.Now().Add(waitAnswer))
	for first := true; ; {
		n, err := f.conn.Read(buf)
		if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
		if err != nil {
			continue // openvpn is not there (yet): one error per packet
		}
		if first {
			first = false
			// This client's whole download comes through here.
			f.conn.SetReadBuffer(buffer)
			r.mu.Lock()
			if f.wait != nil {
				r.waiting.Remove(f.wait)
				f.wait = nil
			}
			r.mu.Unlock()
		}
		f.conn.SetReadDeadline(time.Now().Add(idleFlow))
		if err := c.send(buf[:n], *f.info.Load(), f.client); err != nil && !r.closed.Load() {
			r.mu.Lock()
			if !r.failed {
				r.failed = true
				r.logf("openvpn: answer a client: %v", err)
			}
			r.mu.Unlock()
		}
	}
}

// drop forgets a flow. The caller holds mu.
func (r *relay) drop(f *flow) {
	if f.wait != nil {
		r.waiting.Remove(f.wait)
		f.wait = nil
	}
	if r.flows[f.client] == f {
		delete(r.flows, f.client)
		delete(r.from, localPort(f.conn))
	}
	f.conn.Close()
}

func localPort(c net.Conn) uint16 {
	switch a := c.LocalAddr().(type) {
	case *net.UDPAddr:
		return uint16(a.Port)
	case *net.TCPAddr:
		return uint16(a.Port)
	}
	return 0
}

func (r *relay) listenTCP(port int, v6 bool) error {
	nw, host := family("tcp", v6)
	ln, err := net.Listen(nw, fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return err
	}
	r.ln = append(r.ln, ln)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			c, err := ln.Accept()
			if r.closed.Load() {
				if err == nil {
					c.Close()
				}
				return
			}
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			r.wg.Add(1)
			go r.serveTCP(c.(*net.TCPConn), v6)
		}
	}()
	return nil
}

func (r *relay) serveTCP(c *net.TCPConn, v6 bool) {
	defer r.wg.Done()
	defer c.Close()
	if err := pin(c, v6); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	up, err := (&net.Dialer{}).DialContext(ctx, "tcp4", r.target.String())
	cancel()
	if err != nil {
		return
	}
	defer up.Close()
	r.mu.Lock()
	if r.closed.Load() || len(r.conns) >= maxFlows {
		r.mu.Unlock()
		return
	}
	r.conns[c], r.conns[up] = true, true
	r.from[localPort(up)] = c.RemoteAddr().String()
	r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		io.Copy(up, c)
		up.Close()
		c.Close()
		close(done)
	}()
	io.Copy(c, up)
	up.Close()
	c.Close()
	<-done
	r.mu.Lock()
	delete(r.conns, c)
	delete(r.conns, up)
	delete(r.from, localPort(up))
	r.mu.Unlock()
}

// client is the client behind openvpn's name for it ("127.0.0.1:port").
func (r *relay) client(name string) string {
	a, err := netip.ParseAddrPort(name)
	if err != nil {
		return name
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if from, ok := r.from[a.Port()]; ok {
		return from
	}
	return name
}

func (r *relay) close() {
	// What openvpn told its clients at its end is still on its way.
	time.Sleep(50 * time.Millisecond)
	r.closed.Store(true)
	for _, c := range r.ln {
		c.Close()
	}
	r.mu.Lock()
	for _, f := range r.flows {
		f.conn.Close()
	}
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}
