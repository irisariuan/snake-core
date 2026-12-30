package inspect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/protobuf"
)

// Reply is the answer of a site as a person edits it while it is held
// (Hub.LetReplyGo).
type Reply struct {
	Status int `json:"status"`
	// Headers are as Draft's. Nor is the encoding of the body one of them:
	// Body is the text without it.
	Headers []string `json:"headers"`
	Body    string   `json:"body"`
	// BodyState is BodyFixed if the body goes as it is: it is no text, too
	// long, or not at its end yet.
	BodyState string `json:"body_state,omitempty"`
	// BodyFormat is as Draft's.
	BodyFormat string `json:"body_format,omitempty"`
}

// ReplyAnswer is what the person decided about a held answer.
type ReplyAnswer struct {
	Stop bool `json:"stop"` // the app does not get it
	// Reply is what the app gets instead; nil: the answer as it is.
	Reply *Reply `json:"answer"`
}

var (
	errReplyNotHeld = errors.New("this answer is no longer waiting")
	errReplyBody    = errors.New("the body of this answer goes as it is and cannot be changed")
	errReplyStatus  = errors.New("the status has to be a number from 200 to 599")
	errReplyHead    = errors.New("the answer to a HEAD request has no body")
)

// ofBody are the headers a Reply leaves out.
func ofBody(name string) bool { return notShown(name) || strings.EqualFold(name, "content-encoding") }

// Reply is a held answer, to be edited.
func (h *Hub) Reply(id uint64) (Reply, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.held[id]
	if w == nil || w.reply == nil {
		return Reply{}, errReplyNotHeld
	}
	return *w.reply, nil
}

// LetReplyGo answers a held answer. What cannot be passed on is an error, and
// the answer waits on.
func (h *Hub) LetReplyGo(id uint64, a ReplyAnswer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.held[id]
	if w == nil || w.reply == nil {
		return errReplyNotHeld
	}
	if r := a.Reply; r != nil && !a.Stop {
		if err := r.check(w); err != nil {
			return err
		}
	}
	if !w.take(Answer{Stop: a.Stop, reply: a.Reply}) {
		return errReplyNotHeld
	}
	return nil
}

func (r *Reply) check(w *heldMessage) error {
	if (r.Status < 200 || r.Status > 599) && r.Status != w.reply.Status { // some sites answer 999
		return errReplyStatus
	}
	if _, err := r.header(); err != nil {
		return err
	}
	switch {
	case r.Body == "":
	case w.method == http.MethodHead:
		return errReplyHead
	case w.reply.BodyState == BodyFixed:
		return errReplyBody
	case !content.HasBody(r.Status):
		return fmt.Errorf("an answer with the status %d has no body: leave the body empty", r.Status)
	}
	_, err := bodyOf(r.Body, w.proto)
	return err
}

func (r *Reply) header() (http.Header, error) { return headerOf(r.Headers, ofBody) }

func (r *Reply) differs(from *Reply) bool {
	return r.Status != from.Status || r.Body != from.Body || !slices.Equal(r.Headers, from.Headers)
}

// holdsReply is the holding that the answer to the exchange's request is for
// (nil: none).
func (x *Exchange) holdsReply(host string) *holding {
	if !x.content || x.o.Again {
		return nil
	}
	return x.o.Hub.holds(host, true)
}

// replyRoom is the hub's room for bodies that can be edited. Nobody waits for
// it: without it a body goes as it is.
type replyRoom struct{ h *Hub }

func (r replyRoom) Take(_ context.Context, n int) error {
	if !r.h.roomFor(n) {
		return content.ErrSpace
	}
	return nil
}

func (r replyRoom) Give(n int) { r.h.giveRoom(n) }

// holdReply has an answer wait that is about to be passed on, and changes it
// as the person did. It comes after the rules. stop: it is not to be passed on.
func (x *Exchange) holdReply(resp *http.Response, host string, on *holding) (stop bool) {
	h := x.o.Hub
	r := &Reply{Status: resp.StatusCode, Headers: []string{}}
	w := &heldMessage{host: host, method: x.method, reply: r, answer: make(chan Answer, 1)}
	for _, l := range content.HeaderLines(resp.Header) {
		if name, _, _ := strings.Cut(l, ": "); !ofBody(name) {
			r.Headers = append(r.Headers, asText(l))
		}
	}
	switch {
	case x.method == http.MethodHead:
		r.BodyState = BodyFixed
	case resp.Body == nil || resp.Body == http.NoBody || !content.HasBody(resp.StatusCode) || resp.ContentLength == 0:
	case protobuf.FormatOf(resp.Header.Get("Content-Type")) != protobuf.None:
		if r.Body, w.proto, w.size = x.readProto(x.ctx, &resp.Body, resp.Header, resp.ContentLength, false); w.proto != protobuf.None {
			r.BodyFormat = BodyProtobuf
		} else {
			r.BodyState = BodyFixed
		}
	default:
		texts := content.Texts{Most: max(h.Replies, holdBody), Space: replyRoom{h}, More: x.o.Decoder}
		text, ok, rest, held, _ := texts.Read(x.ctx, resp.Body, resp.Header, resp.ContentLength, false)
		resp.Body, w.size = rest, held
		if r.Body = text; !ok {
			r.BodyState = BodyFixed
		}
	}
	x.mu.Lock()
	blocked := x.ev.Blocked == content.Download // by a rule, on the way
	x.mu.Unlock()
	if blocked {
		h.giveRoom(w.size)
		return true
	}
	if !h.wait(on, x.ev.ID, w) {
		h.giveRoom(w.size)
		return false
	}
	x.replyAs(HeldWaiting)
	a, long, err := x.await(x.ctx, on, w)
	x.mu.Lock()
	x.held += long
	x.mu.Unlock()
	switch {
	case err != nil: // the app went away
		x.replyAs("")
		x.Finish(err)
		return true
	case a.Stop:
		x.mu.Lock()
		x.ev.Blocked = content.Download
		x.mu.Unlock()
		x.replyAs(HeldStopped)
		return true
	case a.reply == nil || !a.reply.differs(r):
		x.replyAs(HeldSent)
		return false
	}
	x.editReply(resp, a.reply, r, w.proto)
	x.replyAs(HeldChanged)
	return false
}

// asText is a header as the person is shown it: what is not UTF-8 in it would
// not come back as it was.
func asText(s string) string { return string([]rune(s)) }

// editReply makes resp what the person wrote, which LetReplyGo has checked.
// was is what they were shown.
func (x *Exchange) editReply(resp *http.Response, r, was *Reply, f protobuf.Format) {
	body, _ := bodyOf(r.Body, f)
	h, _ := r.header()
	// The app is not to keep the changed answer for later, unless the person
	// wrote what it may do.
	theirs := http.Header{}
	for _, k := range []string{"Cache-Control", "Etag", "Last-Modified"} {
		if !slices.Equal(h[k], resp.Header[k]) {
			theirs[k] = h[k]
		}
		delete(h, k)
	}
	h.Set("Cache-Control", "no-store")
	for k, v := range resp.Header {
		if ofBody(k) {
			h[k] = v
			continue
		}
		for i, now := range h[k] {
			if j := slices.IndexFunc(v, func(v string) bool { return asText(v) == now }); j >= 0 {
				h[k][i] = v[j]
			}
		}
	}
	// A 304 may say how long the body is that it does not have.
	has := content.HasBody(r.Status)
	if r.Body != was.Body || has != content.HasBody(was.Status) && x.method != http.MethodHead {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		resp.Body, resp.ContentLength = content.SetText(h, string(body), true), int64(len(body))
		resp.TransferEncoding, resp.Uncompressed = nil, false
		if f.Framed() { // gRPC says in the trailers how it went: a length would leave them out
			h.Del("Content-Length")
			resp.ContentLength = -1
		} else {
			resp.Trailer = nil
		}
	}
	if !has {
		resp.Body, resp.ContentLength = http.NoBody, 0
		h.Del("Content-Length")
	}
	for k, v := range theirs {
		if h[k] = v; len(v) == 0 {
			delete(h, k)
		}
	}
	if r.Status != resp.StatusCode {
		resp.StatusCode = r.Status
		resp.Status = strings.TrimSpace(strconv.Itoa(r.Status) + " " + http.StatusText(r.Status))
	}
	resp.Header = h
	if r.Body != was.Body {
		b := beforeBody(was.Body)
		b.Protobuf = f != protobuf.None
		x.wasBody(b, false)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if b := x.was(); b.RespHeaders == nil { // else rules had changed them, too
		b.RespHeaders = append([]string{}, x.ev.RespHeaders...) // not nil: there were none
	}
	if r.Status != x.ev.Status && x.ev.Before.Status == 0 {
		x.ev.Before.Status = x.ev.Status
	}
	x.ev.Edited = true
	x.ev.Status = r.Status
	x.ev.RespHeaders = content.HeaderLines(h)
	if r.Body != was.Body {
		x.wrote(r.Body, f, false)
	}
}

// replyAs is heldAs for the answer.
func (x *Exchange) replyAs(state string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.ev.HeldAnswer = state
	x.publishLocked(x.gen)
}

// finishHeld ends the exchange if its answer came to its end while it was held.
func (x *Exchange) finishHeld() {
	x.mu.Lock()
	x.open = false
	over, err := x.over, x.overErr
	x.mu.Unlock()
	if over {
		x.Finish(err)
	}
}
