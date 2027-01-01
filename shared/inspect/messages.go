package inspect

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/websock"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/protobuf"
)

const (
	// messagesKeep and messagesMax bound the messages that are kept of one
	// connection, and their bytes. The oldest go first.
	messagesKeep = 500
	messagesMax  = contentMax / 4 // some of the longest (heldMax)
	// textMax is how much is kept of one message, and up to heldMax if whole
	// bodies are kept (Hub.KeepUpTo). binaryMax is for one that is no text:
	// that is only shown as numbers.
	textMax   = 64 << 10
	binaryMax = 2 << 10
	// heldMax is how much of a message rules see. One they may change waits
	// until all of that is there.
	heldMax = 256 << 10
	// startMax is how much of a message a list shows, in letters.
	startMax = 200
)

// Message is one message of a WebSocket.
type Message struct {
	// N counts the messages of the connection, from 1.
	N    uint64    `json:"n"`
	Time time.Time `json:"time"`
	// Sent: by the app. Otherwise the site sent it.
	Sent bool `json:"sent,omitempty"`
	// Kind is "text", "binary" or "close", the goodbye of a side.
	Kind string `json:"kind"`
	Size int64  `json:"size"` // as it came
	// Text is what was sent on, or of a blocked one what came; of a goodbye
	// its reason. Data is that of a binary one.
	Text string `json:"text,omitempty"`
	Data []byte `json:"data,omitempty"`
	Code int    `json:"code,omitempty"` // of a goodbye
	// Cut: Text or Data is only the start.
	Cut     bool `json:"cut,omitempty"`
	Blocked bool `json:"blocked,omitempty"`
	Edited  bool `json:"edited,omitempty"`

	seq uint64 // Hub.seq when it came
}

func (m *Message) size() int { return len(m.Text) + len(m.Data) + 64 }

// Start is the message as a line of a list.
func (m Message) Start() Message {
	m.Data = nil
	var b strings.Builder
	n, space := 0, false
	for _, r := range m.Text {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			space = b.Len() > 0
			continue
		}
		if n >= startMax {
			b.WriteRune('…')
			break
		}
		if space {
			b.WriteByte(' ')
			n++
		}
		b.WriteRune(r)
		n, space = n+1, false
	}
	m.Text = b.String()
	return m
}

// messages has the messages of a WebSocket go through the rules and to the
// viewer. The exchange ends with the connection.
func (x *Exchange) messages(site io.ReadWriteCloser, host string) io.ReadWriteCloser {
	x.mu.Lock()
	x.ev.WebSocket = true
	x.mu.Unlock()
	x.publish()
	at := "ws" + strings.TrimPrefix(x.ev.scheme(), "http") + "://" + host + x.target.RequestURI()
	up, down := &side{x: x, host: host, dir: content.Upload, at: at}, &side{x: x, host: host, dir: content.Download, at: at}
	return &socket{Conn: websock.Wrap(site, up, down, heldMax), x: x, up: up, down: down}
}

type socket struct {
	*websock.Conn
	x        *Exchange
	up, down *side
}

func (s *socket) Close() error {
	err := s.Conn.Close()
	s.up.held.End()
	s.down.held.End()
	s.x.Finish(nil)
	return err
}

// side is one direction of a WebSocket, a websock.Handler.
type side struct {
	x         *Exchange
	host, dir string
	at        string            // the address, for extensions
	noted     map[string]string // why a line cannot be asked, by its label
	mode      websock.Mode

	// The message that is on its way.
	asks  []*content.Rule // those with an extension
	waits bool            // one of asks can change something
	rules []*content.Rule // the others
	keep  bool
	gen   uint64
	most  int // kept of a text
	buf   []byte
	held  websock.Held // buf
	cut   bool         // buf is only the start
	size  int64
	ended bool     // size is all of it
	long  *Message // told once it has ended
}

// Mode picks the rules of now: the connection can be open for hours.
func (s *side) Mode(byte) websock.Mode {
	s.rules = nil
	var asks []*content.Rule
	for _, r := range s.x.pickNow(s.host, s.dir, content.InMessage) {
		if r.Action == content.Extension {
			asks = append(asks, r)
		} else {
			s.rules = append(s.rules, r)
		}
	}
	s.asks, s.waits = s.asking(asks)
	s.keep, s.gen = s.x.keeps()
	s.most = textMax
	if s.keep {
		s.most = textMost(s.x.o.Hub.Most())
	}
	s.buf, s.cut, s.size, s.ended, s.long = nil, false, 0, false, nil
	s.held.Set(0)
	switch {
	case s.waits || content.Changes(s.rules):
		s.mode = websock.Hold
	case s.keep || len(s.rules)+len(s.asks) > 0:
		s.mode = websock.Watch
	default:
		s.mode = websock.Pass
	}
	return s.mode
}

// textMost is how much of a text is kept when that much of a body is
// (Hub.Most).
func textMost(body int64) int {
	if body < 0 {
		return heldMax
	}
	return int(min(max(body, textMax), heldMax))
}

func (s *side) Size(n int, last bool) {
	s.x.mu.Lock()
	if s.dir == content.Upload {
		s.x.ev.Sent += int64(n)
	} else {
		s.x.ev.Recv += int64(n)
	}
	s.x.mu.Unlock()
	s.size, s.ended = s.size+int64(n), last
	switch {
	case last && s.mode == websock.Pass:
		s.tell(&Message{}) // not kept, but counted
	case last && s.long != nil:
		s.tell(s.long)
		s.long = nil
	}
}

func (s *side) Piece(kind byte, p []byte, last bool) {
	if kind == websock.Close {
		s.goodbye(p)
		return
	}
	most := s.most
	if len(s.rules)+len(s.asks) > 0 {
		most = heldMax
	}
	n := 0
	if !s.cut {
		n = min(len(p), s.held.Most(len(s.buf), most)-len(s.buf))
	}
	s.buf = append(s.buf, p[:n]...)
	s.held.Set(cap(s.buf))
	s.cut = s.cut || n < len(p)
	if !last {
		return
	}
	text := kind == websock.Text || content.IsText(s.buf, s.cut)
	if len(s.asks) > 0 {
		s.ask(kind, s.buf, s.cut, true) // they only watch
	}
	if text && len(s.rules) > 0 {
		content.EditMessage(s.rules, s.buf, s.cut, s.hit) // they only count
	}
	if kind != websock.Text && !s.cut {
		content.EditBinary(s.rules, s.buf, s.hit)
	}
	s.tell(s.message(text, s.buf, s.cut))
	s.buf = nil
	s.held.Set(0)
}

func (s *side) Edit(kind byte, p []byte, cut bool) (out []byte, drop bool) {
	out = p
	text := kind == websock.Text || content.IsText(p, cut)
	if len(s.asks) > 0 {
		out, drop = s.ask(kind, p, cut, false)
	}
	if !drop && (kind == websock.Text || content.IsText(out, cut)) {
		out, drop = content.EditMessage(s.rules, out, cut, s.hit)
	}
	if kind != websock.Text && !drop && !cut {
		out = content.EditBinary(s.rules, out, s.hit)
	}
	m := s.message(text, p, cut)
	if !drop && !bytes.Equal(out, p) {
		m = s.message(kind == websock.Text || content.IsText(out, cut), out, cut)
		m.Edited = true
	}
	m.Blocked = drop
	if s.ended {
		s.tell(m)
	} else {
		s.long = m
	}
	return out, drop
}

// asking are those of the lines with an extension that ask now, and whether one
// of them could change something: else messages need not wait. One that cannot
// be asked and blocks nothing is noted once for each reason.
func (s *side) asking(rules []*content.Rule) (asks []*content.Rule, holds bool) {
	for _, r := range rules {
		err := s.x.unready(r)
		watches := s.x.o.Extensions != nil && s.x.o.Extensions.Watches(r.Run.Name)
		switch {
		case err != nil && (watches || !r.Run.Block):
			if at := strconv.Itoa(r.Index) + r.Label(); !watches && s.noted[at] != err.Error() {
				if s.noted == nil {
					s.noted = map[string]string{}
				}
				s.noted[at] = err.Error()
				s.x.ran(r, "", err)
			}
			continue
		case !watches:
			holds = true
		}
		asks = append(asks, r)
	}
	return asks, holds
}

const (
	// socketWait is how long a message waits for room for its copies, which it
	// shares with the bodies that extensions look at.
	socketWait = time.Second
	// socketSmall is the longest message that takes no room, as most are.
	socketSmall = 16 << 10
)

// ask has the extensions look at a message, before all other rules, and at its
// text if there is one to see. gone: the message has gone on, so only those
// that watch are asked, and it waits for no room.
func (s *side) ask(kind byte, p []byte, cut, gone bool) (out []byte, drop bool) {
	out = p
	var full error
	proto := !cut && isProtobuf(kind, p)
	text := !cut && (kind == websock.Text || content.IsText(p, false))
	most, need := 0, len(p)
	if s.x.o.Extensions != nil {
		most, _ = s.x.o.Extensions.Bodies()
	}
	if proto {
		need += min(protoMost*len(p), most)
	}
	if (text || proto) && need > socketSmall && s.x.o.Extensions != nil {
		_, room := s.x.o.Extensions.Bodies()
		ctx, end := context.WithTimeout(s.x.ctx, socketWait)
		if gone || !s.waits {
			end() // now or not
		}
		if full = room.Take(ctx, need); full == nil {
			defer room.Give(need)
		} else {
			full = &extension.Error{Kind: extension.Busy, Message: "too many messages wait for extensions at once"}
		}
		end()
	}
	for _, r := range s.asks {
		watches := s.x.o.Extensions != nil && s.x.o.Extensions.Watches(r.Run.Name)
		if gone && !watches {
			continue // allowed to change something since: from the next one on
		}
		if r.Waits() {
			continue // what it stands behind did not succeed
		}
		err := s.x.unready(r)
		if err == nil {
			if err = full; err != nil && watches {
				s.x.o.Extensions.Missed(r.Run.Name)
			}
		}
		var c extension.SocketChange
		if err == nil {
			m := extension.SocketMessage{URL: s.at, Sent: s.dir == content.Upload}
			if proto {
				if t, ok := protoFor(protobuf.Message, out, "", min(protoMost*max(len(out), protoShort), most)); ok {
					m.Protobuf = &t
				}
			}
			if text {
				t := string(out)
				m.Text = &t
			}
			c, err = s.x.o.Extensions.WebSocket(r.Run.Name, m)
			s.x.o.started(r, c.Starts)
		}
		if err == nil && !c.Block {
			s.x.succeeded(r, c.Failed)
		}
		switch {
		case gone:
		case err == nil && c.Block:
			s.x.ran(r, content.Block, nil)
			return p, true
		case err == nil && c.Text != nil:
			s.x.ran(r, content.Replace, nil)
			out = []byte(c.Data)
			text, proto = kind == websock.Text || content.IsText(out, false), isProtobuf(kind, out)
		case err == nil, watches:
		case r.Run.Block:
			s.x.ran(r, content.Block, err)
			return p, true
		default:
			s.x.ran(r, "", err)
		}
	}
	return out, false
}

// protoShort: of a message as short as that the text may be longer than
// protoMost says.
const protoShort = 4 << 10

// isProtobuf is a guess: nothing says what a binary message holds.
func isProtobuf(kind byte, b []byte) bool {
	return kind != websock.Text && !protobuf.IsMessageText(b, false) && protobuf.Fits(b, false)
}

func (s *side) message(text bool, b []byte, cut bool) *Message {
	m := &Message{Kind: "binary", Cut: cut}
	most := binaryMax
	if text {
		m.Kind, most = "text", s.most
	}
	if len(b) > most {
		m.Cut = true
		for text && most > s.most-utf8.UTFMax && !utf8.RuneStart(b[most]) {
			most--
		}
		b = b[:most]
	}
	if text {
		m.Text = string(b)
	} else {
		m.Data = bytes.Clone(b)
	}
	return m
}

func (s *side) goodbye(p []byte) {
	s.keep, s.gen = s.x.keeps()
	m := &Message{Kind: "close"}
	if s.size = int64(len(p)); len(p) >= 2 {
		m.Code, m.Text = int(binary.BigEndian.Uint16(p)), string(p[2:])
	}
	s.tell(m)
}

// tell publishes a message, or without contents only that there was one.
func (s *side) tell(m *Message) {
	x := s.x
	m.Time, m.Sent, m.Size = time.Now(), s.dir == content.Upload, s.size
	x.mu.Lock()
	defer x.mu.Unlock()
	if m.Kind != "close" {
		if m.Sent {
			x.ev.MsgsSent++
		} else {
			x.ev.MsgsRecv++
		}
	}
	x.ev.Edited = x.ev.Edited || m.Edited
	if m.Blocked {
		x.ev.MsgsBlocked++
	}
	x.msgs++
	m.N = x.msgs
	if s.keep {
		x.publishLocked(s.gen, *m)
	} else {
		x.publishLocked(s.gen)
	}
}

// hit is Exchange.hit for a rule that matched in a message: only the message
// is blocked, not the request.
func (s *side) hit(r *content.Rule) { s.x.count(r) }

// pickNow is pick with the rules of now.
func (x *Exchange) pickNow(host, direction, where string) []*content.Rule {
	rules := x.o.Rules
	if x.o.Now != nil {
		rules = x.o.Now()
	}
	return content.Pick(rules, x.asked(host, x.status), direction, where)
}

// keeps reports whether the hub takes messages now, and what publish takes
// with them.
func (x *Exchange) keeps() (keep bool, gen uint64) {
	h := x.o.Hub
	if keep, gen, _ = h.content(); !keep || h.KeepAll || h.Watching() {
		return keep, gen
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.told || len(x.ev.Matches) > 0, gen
}

// add keeps a message of an event. h.mu is held.
func (h *Hub) add(e *Event, m Message) {
	if n := len(e.Messages); n > 0 && m.N <= e.Messages[n-1].N {
		return // there already
	}
	m.seq = h.seq
	// Who was given the messages keeps them as they are: this only appends.
	e.Messages = append(e.Messages, m)
	e.texts += m.size()
	if len(e.Messages) > messagesKeep || e.texts > messagesMax {
		e.trim(messagesKeep*7/8, messagesMax*7/8) // some more, not to do it each time
	}
}

// trim leaves the newest messages, at most so many and of that size, but the
// last one always. They are
// copied: the old ones would stay in memory with their list.
func (e *Event) trim(keep, most int) {
	drop := 0
	for drop < len(e.Messages)-1 && (len(e.Messages)-drop > keep || e.texts > most) {
		e.texts -= e.Messages[drop].size()
		drop++
	}
	e.Messages = slices.Clone(e.Messages[drop:])
}

// Message returns one message of an event.
func (h *Hub) Message(id, n uint64) (Message, bool) {
	e, _ := h.Event(id)
	for _, m := range e.Messages {
		if m.N == n {
			return m, true
		}
	}
	return Message{}, false
}

// since leaves the messages that came after seq.
func (e *Event) since(seq uint64) {
	i := len(e.Messages)
	for i > 0 && e.Messages[i-1].seq > seq {
		i--
	}
	e.Messages = e.Messages[i:]
}
