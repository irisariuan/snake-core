package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// ALPN is the protocol inside TLS: the helper's JSON API over HTTP/1.1
// (net/http closes connections that agreed on a name it does not know).
const ALPN = "http/1.1"

// Connections at once: in all, from one address, and of those that did not
// show yet who they are. A stranger may hold all of the last kind until their
// handshakes fail, so a new one takes the place of the oldest of the address
// that has the most of them: not a controller's, which has one or two.
const (
	maxConns   = 64
	maxPerAddr = 8
	maxPending = 32
)

// MaxBody is the longest request: a configuration with its rule lists.
const MaxBody = 8 << 20

// relisten is how often listening is tried again when it failed.
var relisten = 10 * time.Second

// Options of a Server.
type Options struct {
	// Handler answers the controllers; it decides what they may do.
	Handler http.Handler
	// Control, when set, keeps the socket (and so the answers) outside
	// the capture (platform.ListenControl).
	Control func(network, address string, c syscall.RawConn) error
	// Allow says which addresses may connect (nil: any).
	Allow func(netip.Addr) bool
	// Body is the longest request it reads, where memory is small (0:
	// MaxBody).
	Body int64
	Logf func(string, ...any)
	// Topic stands before its errors and lines in the log ("": control).
	Topic string
}

// Status is how it goes.
type Status struct {
	On      bool   `json:"on"`
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
	Port    int    `json:"port,omitempty"`
	// Seen are the controllers that asked something since the helper
	// started: when last, and from where.
	Seen []Seen `json:"seen,omitempty"`
}

// Seen is a controller's last request.
type Seen struct {
	Name string    `json:"name"`
	From string    `json:"from"`
	At   time.Time `json:"at"`
}

// Server listens for the controllers.
type Server struct {
	o     Options
	allow *auth.AllowList

	mu     sync.Mutex
	conf   *Config
	srv    *http.Server // nil: not listening
	ln     net.Listener // of srv
	given  *given       // srv's too: Take
	stop   func()       // ends the context of srv's requests
	err    error
	retry  *time.Timer
	closed bool
	seen   map[string]Seen // by pin
}

// New makes a server that is off.
func New(o Options) *Server {
	if o.Topic == "" {
		o.Topic = "control"
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Body <= 0 {
		o.Body = MaxBody
	}
	allow, _ := auth.NewAllowList(nil)
	return &Server{o: o, allow: allow, conf: &Config{}, seen: map[string]Seen{}}
}

// Apply runs c, which has its identity (Fill) if it is on. A removed
// controller is refused from then on, also on an open connection.
func (s *Server) Apply(c *Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New(s.o.Topic + ": closed")
	}
	devs := make([]auth.Device, 0, len(c.Controllers))
	for _, x := range c.Controllers {
		devs = append(devs, auth.Device{Name: x.Name, Pin: x.Pin})
	}
	if err := s.allow.Replace(devs); err != nil {
		return err
	}
	for pin := range s.seen {
		if _, ok := s.allow.Lookup(pin); !ok {
			delete(s.seen, pin)
		}
	}
	old := s.conf
	s.conf = c.Clone()
	if c.On && s.srv != nil && old.TCPPort() == c.TCPPort() && old.Cert == c.Cert {
		return nil
	}
	s.halt()
	return s.start()
}

// Rebind listens anew (the network changed and the socket was bound to
// the old one's interface).
func (s *Server) Rebind() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.halt()
	return s.start()
}

// Close stops for good.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.halt()
}

// halt stops listening and ends the connections. s.mu is held.
func (s *Server) halt() {
	if s.retry != nil {
		s.retry.Stop()
		s.retry = nil
	}
	if s.srv != nil {
		s.srv.Close()
		// srv does not know them before its Serve has started.
		s.ln.Close()
		s.given.Close()
		s.stop() // requests that took their connection from srv
		s.srv, s.ln, s.given = nil, nil, nil
	}
	s.err = nil
}

// start listens if it is on. s.mu is held.
func (s *Server) start() error {
	if !s.conf.On {
		return nil
	}
	err := s.listen()
	if err != nil {
		if s.err == nil || s.err.Error() != err.Error() {
			s.o.Logf("%v", err)
		}
		s.err = err
		var t *time.Timer
		t = time.AfterFunc(relisten, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.retry == t && !s.closed {
				s.start()
			}
		})
		s.retry = t
		return err
	}
	s.err, s.retry = nil, nil
	return nil
}

func (s *Server) listen() error {
	id, err := tls.X509KeyPair([]byte(s.conf.Cert), []byte(s.conf.Key))
	if err != nil {
		return errors.New(s.o.Topic + ": this computer's key is not valid")
	}
	lc := net.ListenConfig{Control: s.o.Control}
	ln, err := lc.Listen(context.Background(), "tcp", ":"+strconv.Itoa(s.conf.TCPPort()))
	if err != nil {
		return fmt.Errorf("%s: %w", s.o.Topic, err)
	}
	l := newLimited(ln, s.o.Allow)
	in := &given{conns: make(chan net.Conn), done: make(chan struct{})}
	lin := newLimited(in, nil)
	ctx, stop := context.WithCancel(context.Background())
	srv := &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		// A request came in, so the handshake is done: a controller.
		ConnState: func(c net.Conn, st http.ConnState) {
			if t, ok := c.(*tls.Conn); ok && st == http.StateActive {
				l.known(t.NetConn())
				lin.known(t.NetConn())
			}
		},
		Handler:           http.HandlerFunc(s.serve),
		ReadHeaderTimeout: 10 * time.Second, // the handshake too
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // strangers' handshakes
	}
	s.srv, s.ln, s.given, s.stop = srv, l, in, stop
	conf := auth.ServerTLS(id, s.allow, ALPN)
	go srv.Serve(tls.NewListener(lin, conf)) // until srv or in is closed
	go func() {
		err := srv.Serve(tls.NewListener(l, conf))
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.srv != srv { // stopped by us
			return
		}
		s.halt()
		s.o.Logf("%s: %v; listening again", s.o.Topic, err)
		if !s.closed {
			s.start()
		}
	}()
	return nil
}

// Take serves a connection that came by another way than the port: from a
// device in a tunnel to this computer. Options.Allow is not asked. The device
// still has to show that it is on the list. While the Server is off it is
// closed.
func (s *Server) Take(c net.Conn) {
	s.mu.Lock()
	in := s.given
	s.mu.Unlock()
	if in == nil {
		c.Close()
		return
	}
	select {
	case in.conns <- c:
	case <-in.done:
		c.Close()
	}
}

// given is a listener for connections that are there already.
type given struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (g *given) Accept() (net.Conn, error) {
	select {
	case c := <-g.conns:
		return c, nil
	case <-g.done:
		return nil, net.ErrClosed
	}
}

func (g *given) Close() error {
	g.once.Do(func() { close(g.done) })
	return nil
}

func (g *given) Addr() net.Addr { return &net.TCPAddr{} }

// serve answers a controller that is still one.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	refuse := func(code int) { http.Error(w, http.StatusText(code), code) }
	if r.TLS == nil {
		refuse(http.StatusForbidden)
		return
	}
	pin, err := auth.PeerPin(*r.TLS)
	if err != nil {
		refuse(http.StatusForbidden)
		return
	}
	// The whole request first: a controller removed while it still sends
	// one is refused too.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.o.Body))
	if err != nil {
		refuse(http.StatusBadRequest)
		return
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	dev, ok := s.allow.Lookup(pin)
	if !ok {
		w.Header().Set("Connection", "close")
		refuse(http.StatusForbidden)
		return
	}
	s.mu.Lock()
	if _, ok := s.allow.Lookup(pin); ok {
		s.seen[pin] = Seen{Name: dev.Name, From: r.RemoteAddr, At: time.Now()}
	}
	s.mu.Unlock()
	s.o.Handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, dev)))
}

type callerKey struct{}

// Caller is the device that sent a request which a Server took.
func Caller(ctx context.Context) (auth.Device, bool) {
	dev, ok := ctx.Value(callerKey{}).(auth.Device)
	return dev, ok
}

// Status is how it goes.
func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{On: s.conf.On, Running: s.srv != nil}
	if s.srv != nil {
		st.Port = s.conf.TCPPort()
	}
	if s.err != nil {
		st.Error = s.err.Error()
	}
	for _, c := range s.conf.Controllers {
		if x, ok := s.seen[c.Pin]; ok {
			st.Seen = append(st.Seen, x)
		}
	}
	return st
}

// limited accepts from the allowed addresses only, and so many at once.
type limited struct {
	net.Listener
	allow   func(netip.Addr) bool
	closing sync.Once

	mu      sync.Mutex
	conns   int            // of controllers
	pending []*limitedConn // the others, the oldest first
	perIP   map[netip.Addr]int
}

func newLimited(ln net.Listener, allow func(netip.Addr) bool) *limited {
	return &limited{Listener: ln, allow: allow, perIP: map[netip.Addr]int{}}
}

// Close returns once the port is free, also while another call closes it: a
// second one of net.Listener does not wait for the first.
func (l *limited) Close() (err error) {
	l.closing.Do(func() { err = l.Listener.Close() })
	return err
}

func (l *limited) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ra, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		ip := ra.Addr().Unmap().WithZone("")
		if l.allow != nil && !l.allow(ip) {
			c.Close()
			continue
		}
		lc := &limitedConn{Conn: c, l: l, ip: ip}
		oldest, ok := l.add(lc)
		if !ok {
			c.Close()
			continue
		}
		if oldest != nil {
			oldest.Close()
		}
		return lc, nil
	}
}

// add counts c, unless there are too many. oldest is to be closed for it.
func (l *limited) add(c *limitedConn) (oldest *limitedConn, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns >= maxConns || l.perIP[c.ip] >= maxPerAddr {
		return nil, false
	}
	if n := len(l.pending); n > 0 && (n >= maxPending || l.conns+n >= maxConns) {
		of := map[netip.Addr]int{}
		for _, x := range l.pending {
			of[x.ip]++
		}
		oldest = l.pending[0]
		for _, x := range l.pending {
			if of[x.ip] > of[oldest.ip] {
				oldest = x
			}
		}
	}
	l.pending = append(l.pending, c)
	l.perIP[c.ip]++
	return oldest, true
}

// known: c is a controller's.
func (l *limited) known(c net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.waits(c); i >= 0 {
		l.pending[i].known = true
		l.pending = slices.Delete(l.pending, i, i+1)
		l.conns++
	}
}

// waits is the place of c in pending, or -1. l.mu is held.
func (l *limited) waits(c net.Conn) int {
	return slices.IndexFunc(l.pending, func(x *limitedConn) bool { return x == c })
}

func (l *limited) remove(c *limitedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.known {
		l.conns--
	} else if i := l.waits(c); i >= 0 {
		l.pending = slices.Delete(l.pending, i, i+1)
	}
	if l.perIP[c.ip]--; l.perIP[c.ip] == 0 {
		delete(l.perIP, c.ip)
	}
}

type limitedConn struct {
	net.Conn
	l     *limited
	ip    netip.Addr
	known bool // l.mu
	once  sync.Once
}

func (c *limitedConn) Close() error {
	c.once.Do(func() { c.l.remove(c) })
	return c.Conn.Close()
}
