// Package websock reads and changes the messages of a WebSocket (RFC 6455)
// while they pass between an app and a site. What is to happen to a message
// is a Handler's to say; the frames, their masks and the pings in between are
// taken care of here.
//
// It takes no extensions, so whoever passes the handshake on leaves them out
// (Offer, Is): messages then come uncompressed, and one that is first looked at
// hours after the connection was opened can be read.
package websock

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
)

// The kinds of messages.
const (
	Text   byte = 1
	Binary byte = 2
	Close  byte = 8 // the goodbye: a code of two bytes and a reason
)

const more byte = 0 // the kind of a message's frames after the first

// Mode is what is to be done with a message.
type Mode int

const (
	Pass  Mode = iota // nothing: it is not even unmasked
	Watch             // it passes as it comes, and Piece gets a copy
	Hold              // it waits until Edit has seen it
)

// Handler decides about the messages of one direction.
type Handler interface {
	// Mode is asked when a message of a kind (Text, Binary) begins. While it
	// says Hold for texts, a connection that breaks the rules of the protocol
	// is ended; otherwise it is left alone from there on, and Mode(Text) asked
	// again with all that comes.
	Mode(kind byte) Mode
	// Piece gets the next part of a watched message, with last its end. Close
	// messages come here too, whole.
	Piece(kind byte, p []byte, last bool)
	// Edit gets a held message and returns what to send on in its place, or
	// drop. cut: it is longer than the limit, this is its start, and what
	// follows is sent on unchanged (or dropped too). p is Edit's to change.
	Edit(kind byte, p []byte, cut bool) (out []byte, drop bool)
	// Size counts the bytes of messages, also of those that only pass. It is
	// called ahead of what gets them, with last at the end of a message.
	Size(n int, last bool)
}

// ErrProtocol ends a connection that does not follow RFC 6455, so that nothing
// gets past a Handler that edits.
var ErrProtocol = errors.New("websocket: not a frame that can be read")

// Is reports whether the answer to a request that asked for a WebSocket (see
// Offer) opens one. It takes out the extensions that a site chose though it
// was offered none: the app did offer some, and would believe it.
func Is(answer *http.Response) bool {
	if answer.StatusCode != http.StatusSwitchingProtocols || !has(answer.Header, "Upgrade", "websocket") {
		return false
	}
	answer.Header.Del("Sec-WebSocket-Extensions")
	return true
}

// Offer reports whether a request asks for a WebSocket, and takes the
// extensions out of it: they are an offer that a site may turn down as well
// (RFC 6455, 9.1).
func Offer(req http.Header) bool {
	if !has(req, "Upgrade", "websocket") {
		return false
	}
	req.Del("Sec-WebSocket-Extensions")
	return true
}

func has(h http.Header, name, want string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), want) {
				return true
			}
		}
	}
	return false
}

// stream is one direction.
type stream struct {
	h     Handler
	most  int // of a held message
	out   []byte
	blind bool // the rest passes unread

	// The frame.
	head   [14]byte
	have   int // bytes of head
	frame  bool
	fin    bool
	kind   byte // of the frame
	masked bool
	mask   [4]byte
	at     int    // place in the mask
	left   uint64 // of its payload
	ctl    []byte // of a goodbye

	// The message.
	open bool
	msg  byte // its kind
	mode Mode
	buf  []byte // held
	sent bool   // held, and its start was sent on: the rest passes
	drop bool
	tmp  []byte

	held Held // buf
}

const (
	// heldRoom is how much of the messages being held may be kept at once, of
	// all connections: a phone gives a VPN little memory. While it is full, no
	// more than a small message (small) is held of one.
	heldRoom = 8 << 20
	small    = 16 << 10
)

var heldAll atomic.Int64

// Held is what the start of a message that is not all there takes of the
// memory for all of them. The zero value is ready.
type Held struct {
	n     atomic.Int64
	ended atomic.Bool
}

// Set says how large the buffer is now. Small ones do not count.
func (h *Held) Set(size int) {
	if size <= small {
		size = 0
	}
	if n := int64(size); n != h.n.Load() {
		heldAll.Add(n - h.n.Swap(n))
		if h.ended.Load() {
			h.End()
		}
	}
}

// End is for a connection that was closed, maybe while Set runs.
func (h *Held) End() {
	h.ended.Store(true)
	heldAll.Add(-h.n.Swap(0))
}

// Most is how long a buffer may get that has so many bytes and may have most.
func (h *Held) Most(have, most int) int {
	if heldAll.Load() > heldRoom {
		return min(most, max(small, have))
	}
	return most
}

// feed takes what came and returns what to send on; it is good until the next
// call. p is not changed.
func (s *stream) feed(p []byte) ([]byte, error) {
	if s.blind {
		if s.h.Mode(Text) == Hold {
			return nil, ErrProtocol // a rule that came since
		}
		return p, nil
	}
	s.out = s.out[:0]
	for len(p) > 0 || s.frame && s.left == 0 {
		if !s.frame {
			n := s.size()
			k := copy(s.head[s.have:n], p)
			s.have += k
			p = p[k:]
			if s.have < n || s.size() > n {
				continue
			}
			if !s.begin() {
				if s.h.Mode(Text) == Hold || s.open && s.mode == Hold {
					return s.out, ErrProtocol
				}
				// Whoever it is for will end it, or knows better.
				s.blind, s.buf = true, nil
				s.held.Set(cap(s.buf))
				s.out = append(append(s.out, s.head[:s.have]...), p...)
				return s.out, nil
			}
			continue
		}
		n := len(p)
		if uint64(n) > s.left {
			n = int(s.left)
		}
		s.left -= uint64(n)
		if err := s.payload(p[:n], s.left == 0); err != nil {
			return s.out, err
		}
		p = p[n:]
		if s.left == 0 {
			s.frame, s.have = false, 0
		}
	}
	return s.out, nil
}

// size is how long the head is, as far as is known.
func (s *stream) size() int {
	if s.have < 2 {
		return 2
	}
	n := 2
	switch s.head[1] & 0x7f {
	case 126:
		n += 2
	case 127:
		n += 8
	}
	if s.head[1]&0x80 != 0 {
		n += 4
	}
	return n
}

// begin reads the head; false: it is none.
func (s *stream) begin() bool {
	b := s.head[0]
	s.fin, s.kind = b&0x80 != 0, b&0x0f
	i := 2
	switch n := s.head[1] & 0x7f; n {
	case 126:
		s.left, i = uint64(binary.BigEndian.Uint16(s.head[2:])), 4
	case 127:
		s.left, i = binary.BigEndian.Uint64(s.head[2:]), 10
	default:
		s.left = uint64(n)
	}
	if s.masked = s.head[1]&0x80 != 0; s.masked {
		copy(s.mask[:], s.head[i:])
	}
	s.at = 0
	control := s.kind >= Close
	switch {
	case b&0x70 != 0, s.left>>63 != 0, s.kind > Binary && s.kind < Close, s.kind > 10,
		control && (!s.fin || s.left > 125), !control && (s.kind == more) != s.open:
		return false
	}
	s.frame = true
	if control {
		s.ctl = s.ctl[:0]
		s.out = append(s.out, s.head[:s.have]...)
		return true
	}
	if s.kind != more {
		s.open, s.msg, s.mode = true, s.kind, s.h.Mode(s.kind)
		s.sent, s.drop, s.buf = false, false, s.buf[:0]
	}
	if s.mode != Hold {
		s.out = append(s.out, s.head[:s.have]...)
	}
	return true
}

// payload takes the next part of a frame; end: its last one.
func (s *stream) payload(p []byte, end bool) error {
	if s.kind >= Close {
		s.out = append(s.out, p...)
		if s.kind == Close {
			if s.ctl = append(s.ctl, s.plain(p)...); end {
				s.h.Piece(Close, s.ctl, true)
			}
		}
		return nil
	}
	last := end && s.fin
	if last {
		s.open = false
	}
	s.h.Size(len(p), last)
	switch {
	case s.mode == Pass:
		s.out = append(s.out, p...)
	case s.mode == Watch:
		s.out = append(s.out, p...)
		s.h.Piece(s.msg, s.plain(p), last)
	case s.drop:
	case s.sent:
		return s.write(more, last, s.plain(p))
	default:
		for !s.sent && !s.drop {
			n := min(len(p), s.held.Most(len(s.buf), s.most)-len(s.buf))
			s.buf = append(s.buf, s.plain(p[:n])...)
			s.held.Set(cap(s.buf))
			p = p[n:]
			if len(p) == 0 && !last {
				return nil // also when it is full: this may be all of it
			}
			cut := len(p) > 0
			b, drop := s.h.Edit(s.msg, s.buf, cut)
			if cap(s.buf) > small {
				s.buf = nil // connections are open for hours
				s.held.Set(cap(s.buf))
			}
			if s.drop = drop; drop {
				return nil
			}
			if err := s.write(s.msg, !cut, b); err != nil || !cut {
				return err
			}
			s.sent = true
		}
		return s.write(more, last, s.plain(p))
	}
	return nil
}

// plain is p unmasked, good until the next call.
func (s *stream) plain(p []byte) []byte {
	if !s.masked {
		return p
	}
	if cap(s.tmp) < len(p) {
		s.tmp = make([]byte, len(p))
	}
	t := s.tmp[:len(p)]
	for i, b := range p {
		t[i] = b ^ s.mask[(s.at+i)&3]
	}
	s.at = (s.at + len(p)) & 3
	return t
}

// write sends a frame on. It is masked as the ones that come are, but with a
// new key: nobody may be able to tell it before (RFC 6455, 5.3).
func (s *stream) write(kind byte, fin bool, p []byte) error {
	if len(p) == 0 && !fin && kind == more {
		return nil
	}
	b := kind
	if fin {
		b |= 0x80
	}
	var m byte
	if s.masked {
		m = 0x80
	}
	s.out = append(s.out, b)
	switch n := len(p); {
	case n < 126:
		s.out = append(s.out, m|byte(n))
	case n < 1<<16:
		s.out = binary.BigEndian.AppendUint16(append(s.out, m|126), uint16(n))
	default:
		s.out = binary.BigEndian.AppendUint64(append(s.out, m|127), uint64(n))
	}
	if !s.masked {
		s.out = append(s.out, p...)
		return nil
	}
	var key [4]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	s.out = append(s.out, key[:]...)
	i := len(s.out)
	s.out = append(s.out, p...)
	for j := range p {
		s.out[i+j] ^= key[j&3]
	}
	return nil
}

// Conn is the site's end of a WebSocket, whose messages pass handlers: what
// is read is what the site sends, what is written what the app does. One
// goroutine may read while another writes.
type Conn struct {
	site     io.ReadWriteCloser
	up, down stream
	rest     []byte // read and not given out yet
	err      error  // behind rest
}

// Wrap returns site with its messages going through the two handlers. most is
// how much of a held message is kept in memory.
func Wrap(site io.ReadWriteCloser, up, down Handler, most int) *Conn {
	return &Conn{site: site, up: stream{h: up, most: most}, down: stream{h: down, most: most}}
}

// shrink lets a large out go once it was passed on.
func (s *stream) shrink() {
	if cap(s.out) > 64<<10 {
		s.out = nil
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.rest) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		n, err := c.site.Read(p)
		if n > 0 {
			var ferr error
			if c.rest, ferr = c.down.feed(p[:n]); ferr != nil {
				err = ferr
			}
		}
		c.err = err
	}
	n := copy(p, c.rest) // once nothing is read any more, rest is p itself
	if c.rest = c.rest[n:]; len(c.rest) == 0 {
		c.rest = nil
		c.down.shrink()
	}
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	out, err := c.up.feed(p)
	if len(out) > 0 {
		if _, werr := c.site.Write(out); werr != nil {
			return 0, werr
		}
	}
	c.up.shrink()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// CloseWrite passes on that the app sends no more.
func (c *Conn) CloseWrite() error {
	if w, ok := c.site.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.site.Close()
}

// Close ends the connection.
func (c *Conn) Close() error {
	err := c.site.Close()
	c.up.held.End()
	c.down.held.End()
	return err
}
