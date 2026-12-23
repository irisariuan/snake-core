package sni

import (
	"errors"
	"net"
	"time"
)

const (
	// maxWait is how long a program may take to begin: one that waits for
	// the server to speak first is held up this long.
	maxWait = 2 * time.Second
	// maxPackets bounds the QUIC datagrams held back. A ClientHello with
	// post-quantum keys takes two or three.
	maxPackets = 8
	// quicGap is how long the next one may take.
	quicGap = 200 * time.Millisecond
)

// TCP reads the start of a program's connection up to its ClientHello and
// returns the server name in it ("" when it names none, or it is not TLS),
// and the connection with nothing of it missing.
func TCP(c net.Conn) (string, net.Conn) {
	h, _, c := TCPHello(c)
	return h.ServerName, c
}

// TCPHello is TCP with all that is read of the ClientHello. whole: it was
// there, complete and well formed.
func TCPHello(c net.Conn) (_ Hello, whole bool, _ net.Conn) {
	c.SetReadDeadline(time.Now().Add(maxWait))
	defer c.SetReadDeadline(time.Time{})
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		h, perr := parseHello(got)
		var t net.Error
		if errors.As(err, &t) && t.Timeout() {
			err = nil
			perr = errNotTLS // enough waited
		}
		if err != nil || !errors.Is(perr, errNeedMore) {
			return h, perr == nil, &stream{Conn: c, got: got, err: err}
		}
	}
}

// stream gives what was read first, and the error it ended with.
type stream struct {
	net.Conn
	got []byte
	err error
}

func (s *stream) Read(p []byte) (int, error) {
	if len(s.got) > 0 {
		n := copy(p, s.got)
		if s.got = s.got[n:]; len(s.got) == 0 {
			s.got = nil
		}
		return n, nil
	}
	if s.err != nil {
		return 0, s.err
	}
	return s.Conn.Read(p)
}

func (s *stream) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return s.Conn.Close()
}

// UDP is TCP for a flow of datagrams, which may be QUIC. begins: the flow
// begins a QUIC connection. buf is used while it runs and must hold the
// longest datagram.
func UDP(c net.Conn, buf []byte) (name string, begins bool, _ net.Conn) {
	h, begins, c := UDPHello(c, buf)
	return h.ServerName, begins, c
}

// UDPHello is UDP with all that is read of the ClientHello.
func UDPHello(c net.Conn, buf []byte) (_ Hello, begins bool, _ net.Conn) {
	defer c.SetReadDeadline(time.Time{})
	p := &packets{Conn: c}
	var hello cryptoStream
	for wait := maxWait; len(p.got) < maxPackets; wait = quicGap {
		c.SetReadDeadline(time.Now().Add(wait))
		n, err := c.Read(buf)
		if err != nil {
			var t net.Error
			if !errors.As(err, &t) || !t.Timeout() {
				p.err = err
			}
			break
		}
		p.got = append(p.got, append([]byte(nil), buf[:n]...))
		pkts, err := parseDatagram(buf[:n])
		if err != nil {
			if len(p.got) == 1 {
				return Hello{}, false, p
			}
			continue // 0-RTT data between the parts
		}
		for _, k := range pkts {
			if hello.add(k.frags) != nil {
				return Hello{}, true, p
			}
		}
		if h, err := hello.hello(); !errors.Is(err, errNeedMore) {
			return h, true, p
		}
	}
	return hello.partialHello(), len(p.got) > 0, p
}

// packets gives the datagrams that were read first, one at a time.
type packets struct {
	net.Conn
	got [][]byte
	err error
}

func (p *packets) Read(b []byte) (int, error) {
	if len(p.got) > 0 {
		n := copy(b, p.got[0])
		if p.got = p.got[1:]; len(p.got) == 0 {
			p.got = nil
		}
		return n, nil
	}
	if p.err != nil {
		return 0, p.err
	}
	return p.Conn.Read(b)
}
