// Package flows takes connections from Apple's network extension: the
// Mac app's transparent proxy (NETransparentProxyProvider in
// snake-app/mac/Extension), which the system hands every connection a
// program opens. It is the other way into the engine beside package
// capture, which makes connections out of a virtual interface's packets.
//
// The extension decides nothing itself. It opens one stream on the
// helper's flow socket per connection, says whose it is and where it
// goes, and is told what to do. Each message is one line of JSON:
//
//	-> {"v":1,"kind":"tcp","pid":812,"id":"com.apple.curl","host":"example.org","dst":"93.184.215.14:443"}
//	<- {"do":"pass"}    leave it to the system: it goes out as if there were no Snake
//	<- {"do":"take"}    keep it; for tcp one of these follows:
//	<- {"do":"open"}    the way out is open: answer the program
//	<- {"do":"refuse"}  refuse the program
//	-> {"do":"opened"}  after open: the program's data follows, both ways
//
// The first answer (pass or take) comes at once, since the system waits
// for it. After take of a udp flow both ways carry datagrams, each with
// the far address it goes to or comes from (see appendDatagram).
//
// One more stream stays open for as long as the extension runs:
//
//	-> {"v":1,"kind":"hello"}
//	<- {"do":"hello"}
package flows

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/capture"
	"github.com/irisariuan/snake-core/config"
)

// Version of the messages; a flow of another version is refused.
const Version = 1

// Handler takes the connections (engine.Engine).
type Handler interface {
	capture.Handler
	// Pass reports whether a new connection may be left to the system:
	// it would go out directly, unchanged. It must not wait for anything.
	Pass(network string, src, dst netip.AddrPort) bool
	// Learn says that a program connects to addr by this name.
	Learn(addr netip.Addr, name string)
}

// Server answers the extension.
type Server struct {
	// AppOf finds the program with a process id.
	AppOf func(pid int) config.App
	// Changed, when set, is called when the extension came or went.
	// Set it before Serve.
	Changed func()
	Logf    func(string, ...any)

	mu    sync.Mutex
	h     Handler
	hold  bool
	turn  chan struct{} // closed and replaced when h or hold changes
	hello int
	apps  map[netip.AddrPort]config.App
	next  uint64
}

// NewServer makes a server that passes everything until Route.
func NewServer(appOf func(pid int) config.App) *Server {
	return &Server{AppOf: appOf, Logf: func(string, ...any) {}, turn: make(chan struct{}), apps: map[netip.AddrPort]config.App{}}
}

// Listen opens the flow socket. Only root may use it: the extension runs
// as root, and who can open it can speak for any program.
func Listen(path string) (net.Listener, error) {
	os.Remove(path)
	ln, err := listenPrivate(path)
	if err != nil {
		return nil, fmt.Errorf("the extension's socket: %w", err)
	}
	return ln, nil
}

// Serve answers the extension on ln until it is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of file descriptors, for one: later there may be some.
			s.Logf("the extension's socket: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			s.serve(c)
		}()
	}
}

// Connected reports whether the extension runs.
func (s *Server) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hello > 0
}

func (s *Server) set(h Handler, hold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h, s.hold = h, hold
	close(s.turn)
	s.turn = make(chan struct{})
}

// Route hands new connections to h.
func (s *Server) Route(h Handler) { s.set(h, false) }

// Off passes every new connection.
func (s *Server) Off() { s.set(nil, false) }

// Hold keeps new connections waiting for Route, so none slips past the
// policies while the engine is exchanged. After Off they are refused:
// the program tries again.
func (s *Server) Hold() { s.set(nil, true) }

// App is the program of a flow, by the source address the flow was given
// to the handler with.
func (s *Server) App(src netip.AddrPort) config.App {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apps[src]
}

type message struct {
	V    int    `json:"v"`
	Kind string `json:"kind"`
	PID  int    `json:"pid"`
	ID   string `json:"id"`
	Host string `json:"host"`
	Dst  string `json:"dst"`
	Do   string `json:"do"`
}

const (
	helloWait = 5 * time.Second
	openWait  = 10 * time.Second
	holdWait  = 10 * time.Second
	writeWait = 10 * time.Second
	lineMax   = 16 << 10
)

// readLine reads one message. The reader keeps what follows it.
func readLine(r *bufio.Reader) (message, error) {
	var m message
	b, err := r.ReadSlice('\n')
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

func say(c net.Conn, do string) error {
	c.SetWriteDeadline(time.Now().Add(writeWait))
	defer c.SetWriteDeadline(time.Time{})
	_, err := io.WriteString(c, `{"do":"`+do+"\"}\n")
	return err
}

func (s *Server) serve(c net.Conn) {
	r := bufio.NewReaderSize(c, lineMax)
	c.SetReadDeadline(time.Now().Add(helloWait))
	m, err := readLine(r)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	if m.V != Version {
		s.Logf("the extension speaks version %d, not %d: update the app and the helper together", m.V, Version)
		say(c, "take")
		say(c, "refuse")
		return
	}
	if m.Kind == "hello" {
		s.serveHello(c, r)
		return
	}
	dst, err := netip.ParseAddrPort(m.Dst)
	if err != nil || (m.Kind != "tcp" && m.Kind != "udp") {
		say(c, "take")
		say(c, "refuse")
		return
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if m.PID == os.Getpid() || stays(dst.Addr()) {
		say(c, "pass")
		return
	}
	app := s.AppOf(m.PID)
	app.ID = m.ID
	// What the helper starts (its OpenVPN server) is its own.
	if slices.Contains(app.ParentPIDs, os.Getpid()) {
		say(c, "pass")
		return
	}
	s.mu.Lock()
	h, hold, turn := s.h, s.hold, s.turn
	s.mu.Unlock()
	took := false
	if hold {
		if say(c, "take") != nil {
			return
		}
		took = true
		h = s.await(turn)
		if h == nil {
			say(c, "refuse")
			return
		}
	}
	if h == nil {
		say(c, "pass")
		return
	}
	src := s.enter(app)
	defer s.leave(src)
	// For a lookup the name is the one asked for, not the resolver's.
	if m.Host != "" && dst.Port() != 53 {
		h.Learn(dst.Addr(), m.Host)
	}
	if !took {
		if h.Pass(m.Kind, src, dst) {
			say(c, "pass")
			return
		}
		if say(c, "take") != nil {
			return
		}
	}
	if m.Kind == "udp" {
		s.serveUDP(h, src, c, r)
		return
	}
	h.TCP(src, dst, func() (net.Conn, error) {
		if err := say(c, "open"); err != nil {
			return nil, fmt.Errorf("%w (%v)", capture.ErrAbandoned, err)
		}
		c.SetReadDeadline(time.Now().Add(openWait))
		m, err := readLine(r)
		if err != nil || m.Do != "opened" {
			return nil, fmt.Errorf("%w (%v)", capture.ErrAbandoned, err)
		}
		c.SetReadDeadline(time.Time{})
		return &stream{Conn: c, r: r}, nil
	}, func() { say(c, "refuse") })
}

// await waits for Route after Hold; nil: it did not come.
func (s *Server) await(turn <-chan struct{}) Handler {
	end := time.NewTimer(holdWait)
	defer end.Stop()
	for {
		select {
		case <-turn:
		case <-end.C:
			return nil
		}
		s.mu.Lock()
		h, hold, t := s.h, s.hold, s.turn
		s.mu.Unlock()
		if !hold {
			return h
		}
		turn = t
	}
}

func (s *Server) serveHello(c net.Conn, r *bufio.Reader) {
	if say(c, "hello") != nil {
		return
	}
	s.count(1)
	defer s.count(-1)
	io.Copy(io.Discard, r) // until the extension ends
}

func (s *Server) count(n int) {
	s.mu.Lock()
	before := s.hello > 0
	s.hello += n
	changed := before != (s.hello > 0)
	s.mu.Unlock()
	if changed && s.Changed != nil {
		s.Changed()
	}
}

// stays: addresses that never went through the virtual interface either
// (this computer, the link, multicast).
func stays(a netip.Addr) bool {
	return a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// flowNet is where the flows' source addresses are from. The extension
// is not told the program's port, so each flow gets an address of its
// own, which only names it (App).
var flowNet = netip.MustParseAddr("fd53:6e61:6b65:f::")

func (s *Server) enter(app config.App) netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	b := flowNet.As16()
	binary.BigEndian.PutUint64(b[8:], s.next)
	src := netip.AddrPortFrom(netip.AddrFrom16(b), 1)
	s.apps[src] = app
	return src
}

func (s *Server) leave(src netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.apps, src)
}

// stream is the program's side of a TCP connection.
type stream struct {
	net.Conn
	r *bufio.Reader
}

func (c *stream) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite tells the program that nothing more comes.
func (c *stream) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
