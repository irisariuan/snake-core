// Package flows takes TCP connections from Apple's network extension: the
// Mac app's transparent proxy (NETransparentProxyProvider in
// snake-app/mac/Extension), which the system hands the connections that
// programs open.
//
// It works beside the virtual interface (package capture), never instead
// of it. What the extension knows better is whose a connection is and
// the name it was opened by; and the system's own TCP carries the
// program's side. Whatever does not come this way goes through the
// virtual interface as ever, under the same policies: UDP, lookups,
// connections older than the extension, and all of them when the
// extension is off, ends, or does not get an answer. (A socket the
// extension has once left alone never comes back to it, xnu
// flow_divert.c SOF1_FLOW_DIVERT_SKIP: so it must not be the only way.)
//
// The extension decides nothing itself. It opens one stream on the
// helper's flow socket per connection and asks. Messages are lines of
// JSON:
//
//	-> {"v":1,"pid":812,"host":"example.org","dst":"93.184.215.14:443"}
//	<- {"do":"pass"}    leave it to the system (and so to the virtual interface)
//	<- {"do":"take"}    keep it; one of these follows:
//	<- {"do":"open"}    the way out is open: answer the program
//	<- {"do":"refuse"}  refuse the program
//	-> {"do":"opened"}  after open: the program's data follows, both ways
//
// The extension asks only about connections it may carry elsewhere: one
// that its program bound to an interface it leaves alone itself, as the
// virtual interface never gets those either.
//
// The first answer comes at once, since the system waits for it.
package flows

import (
	"bufio"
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
	"github.com/irisariuan/snake-core/shared/config"
)

// Version of the messages. A connection of another version is passed.
const Version = 1

// Handler takes the connections (engine.Engine).
type Handler interface {
	// Captures reports whether a connection to dst is one that the
	// virtual interface would get too. It must not wait for anything.
	Captures(dst netip.AddrPort) bool
	// Flow handles a connection as capture.Handler's TCP does, for a
	// program that is known. name is the name the program connects to
	// ("": it gave an address).
	Flow(app config.App, name string, dst netip.AddrPort, accept func() (net.Conn, error), reject func())
}

// Server answers the extension.
type Server struct {
	// AppOf finds the program with a process id.
	AppOf func(pid int) (config.App, bool)
	Logf  func(string, ...any)

	mu    sync.Mutex
	h     Handler
	taken map[net.Conn]struct{} // of h
	odd   sync.Once
}

// NewServer makes a server that passes everything until Route.
func NewServer(appOf func(pid int) (config.App, bool)) *Server {
	return &Server{AppOf: appOf, Logf: func(string, ...any) {}, taken: map[net.Conn]struct{}{}}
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

// Route hands new connections to h; nil passes them all. The connections
// of the handler before it end, as they do with the virtual interface.
func (s *Server) Route(h Handler) {
	s.mu.Lock()
	old := s.taken
	s.h, s.taken = h, map[net.Conn]struct{}{}
	s.mu.Unlock()
	for c := range old {
		c.Close()
	}
}

// takenMax connections may come this way at once; more go through the
// virtual interface, which costs no file descriptor for the program's
// side.
const takenMax = 2048

// take notes that h has c; false: h is not the handler any more, or
// there are too many.
func (s *Server) take(h Handler, c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h != h || len(s.taken) >= takenMax {
		return false
	}
	s.taken[c] = struct{}{}
	return true
}

func (s *Server) leave(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.taken, c)
}

type message struct {
	V    int    `json:"v,omitempty"`
	PID  int    `json:"pid,omitempty"`
	Host string `json:"host,omitempty"`
	Dst  string `json:"dst,omitempty"`
	Do   string `json:"do,omitempty"`
}

const (
	askWait   = 5 * time.Second
	openWait  = 10 * time.Second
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
	c.SetReadDeadline(time.Now().Add(askWait))
	m, err := readLine(r)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	h, app, dst, ok := s.wants(m)
	if !ok || !s.take(h, c) {
		say(c, "pass")
		return
	}
	defer s.leave(c)
	if u, ok := c.(*net.UnixConn); ok {
		// The system's own size is a few KB.
		u.SetReadBuffer(256 << 10)
		u.SetWriteBuffer(256 << 10)
	}
	if say(c, "take") != nil {
		return
	}
	h.Flow(app, m.Host, dst, func() (net.Conn, error) {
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

// wants tells whether a connection is one for the handler; if not, it is
// passed.
func (s *Server) wants(m message) (h Handler, app config.App, dst netip.AddrPort, ok bool) {
	s.mu.Lock()
	h = s.h
	s.mu.Unlock()
	if h == nil {
		return
	}
	if m.V != Version {
		s.odd.Do(func() {
			s.Logf("the network extension speaks version %d, not %d, and is not used: update the app and the helper together", m.V, Version)
		})
		return
	}
	dst, err := netip.ParseAddrPort(m.Dst)
	if err != nil || m.PID <= 0 || m.PID == os.Getpid() {
		return
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	// Rules know addresses without a zone, as packets have them.
	if a := dst.Addr(); a.Zone() != "" || !a.IsGlobalUnicast() || !h.Captures(dst) {
		return
	}
	// What the helper starts (its OpenVPN server) is its own.
	app, ok = s.AppOf(m.PID)
	return h, app, dst, ok && !slices.Contains(app.ParentPIDs, os.Getpid())
}

// stream is the program's side of a connection.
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
