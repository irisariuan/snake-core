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
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
)

// ALPN is the protocol inside TLS: the helper's JSON API over HTTP/1.1
// (net/http closes connections that agreed on a name it does not know).
const ALPN = "http/1.1"

// Connections at once, in all and from one address: strangers' ones are
// among them until their handshake has failed.
const (
	maxConns   = 64
	maxPerAddr = 8
)

// maxBody is the longest request, as the helper's API has it for the
// server's settings.
const maxBody = 1 << 20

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
	Logf  func(string, ...any)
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
	err    error
	retry  *time.Timer
	closed bool
	seen   map[string]Seen // by pin
}

// New makes a server that is off.
func New(o Options) *Server {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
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
		return errors.New("control: closed")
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
		s.ln.Close() // srv does not know it before its Serve has started
		s.srv, s.ln = nil, nil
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
		return errors.New("control: this computer's key is not valid")
	}
	lc := net.ListenConfig{Control: s.o.Control}
	ln, err := lc.Listen(context.Background(), "tcp", ":"+strconv.Itoa(s.conf.TCPPort()))
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.serve),
		ReadHeaderTimeout: 10 * time.Second, // the handshake too
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // strangers' handshakes
	}
	s.srv, s.ln = srv, ln
	go func() {
		err := srv.Serve(tls.NewListener(&limited{Listener: ln, allow: s.o.Allow, perIP: map[netip.Addr]int{}}, auth.ServerTLS(id, s.allow, ALPN)))
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.srv != srv { // stopped by us
			return
		}
		s.halt()
		s.o.Logf("control: %v; listening again", err)
		if !s.closed {
			s.start()
		}
	}()
	return nil
}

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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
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
	s.o.Handler.ServeHTTP(w, r)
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
	allow func(netip.Addr) bool

	mu    sync.Mutex
	all   int
	perIP map[netip.Addr]int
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
		l.mu.Lock()
		full := l.all >= maxConns || l.perIP[ip] >= maxPerAddr
		if !full {
			l.all++
			l.perIP[ip]++
		}
		l.mu.Unlock()
		if full {
			c.Close()
			continue
		}
		return &limitedConn{Conn: c, done: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.all--
			if l.perIP[ip]--; l.perIP[ip] == 0 {
				delete(l.perIP, ip)
			}
		}}, nil
	}
}

type limitedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}
