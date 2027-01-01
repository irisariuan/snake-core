package inspect

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/protobuf"
)

// Extensions asks the extensions of the settings (extension.Host).
type Extensions interface {
	Request(name string, m extension.Message) (extension.Change, error)
	Answer(name string, m extension.Message) (extension.Change, error)
	WebSocket(name string, m extension.SocketMessage) (extension.SocketChange, error)
	// Ready says why such a question would not be asked now.
	Ready(name, function string) error
	// Watches says whether it changes nothing: then it also blocks nothing
	// when it fails.
	Watches(name string) bool
	// Missed notes in the log of one that watches that it was not asked about
	// a message, as there was no room for it.
	Missed(name string)
	Bodies() (most int, room *extension.Room)
}

// Extensions come before all other rules, which then apply to what they made
// of the message: a rule that blocks also blocks that. They get what the app
// and the site sent. Several for one message come one after the other.

var errNoExtensions = errors.New("extensions cannot be used here")

// asks are the lines whose extensions are to look at a message.
func (x *Exchange) asks(host, direction string, status int) (out []*content.Rule) {
	if x.faked && direction == content.Download {
		return nil
	}
	for _, r := range x.pickAt(host, direction, content.Whole, status) {
		if r.Action == content.Extension {
			out = append(out, r)
		}
	}
	return out
}

// ready are the lines whose extensions are likely to change the answer: for
// one that only watches the request stays as it is.
func (x *Exchange) ready(host string) []*content.Rule {
	return slices.DeleteFunc(x.asks(host, content.Download, content.AnyStatus), func(r *content.Rule) bool { return x.unready(r) != nil || x.o.Extensions.Watches(r.Run.Name) })
}

// unready says why the extension of a line cannot be asked.
func (x *Exchange) unready(r *content.Rule) error {
	switch {
	case x.o.Extensions == nil:
		return errNoExtensions
	case r.Where == content.InMessage:
		return x.o.Extensions.Ready(r.Run.Name, extension.OnWebSocket)
	case r.Direction == content.Upload:
		return x.o.Extensions.Ready(r.Run.Name, extension.OnRequest)
	}
	return x.o.Extensions.Ready(r.Run.Name, extension.OnAnswer)
}

// ran notes what an extension did.
func (x *Exchange) ran(r *content.Rule, did string, problem error) {
	if did != "" && x.o.Hub != nil {
		x.o.Hub.count(did)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if did == content.Replace || did == content.Fake {
		x.ev.Edited = true
	}
	i := slices.IndexFunc(x.ev.Matches, func(m Match) bool {
		return m.Index == r.Index && m.Direction == r.Direction && m.Action == r.Action && m.Rule == r.Label() // see count
	})
	if i < 0 {
		i = len(x.ev.Matches)
		x.ev.Matches = append(x.ev.Matches, Match{Policy: x.o.Policy, Rule: r.Label(), Index: r.Index, Direction: r.Direction, Where: r.Where, Action: r.Action})
	}
	x.ev.Matches[i].Count++
	if problem != nil {
		x.ev.Matches[i].Problem = problem.Error()
	}
}

func (o *Options) started(r *content.Rule, all []extension.Start) {
	if len(all) > 0 && o.Started != nil {
		o.Started(r.Run.Name, all)
	}
}

// succeeded: the extension of a line answered and does not block, so what stands behind
// then in its line counts. failed: it only watches and gave no answer.
func (x *Exchange) succeeded(r *content.Rule, failed bool) {
	if failed {
		return
	}
	content.Succeeded(r, func(f *content.Rule) {
		if f != r { // what the extension did is told by ran
			x.hit(f)
		}
	})
}

// ask asks the extension of a line about m, whose body is read before if there
// is one to ask. ok: it answered and does not block.
func (x *Exchange) ask(r *content.Rule, m *extension.Message, b *heldBody) (c extension.Change, ok, blocked bool) {
	err := x.unready(r)
	if err == nil {
		if m.Body == nil {
			m.Body, err = b.read()
			if m.Body != nil {
				m.Format = b.proto
			}
		}
		switch {
		case err != nil:
			err = &extension.Error{Kind: extension.Busy, Message: err.Error()}
		case r.Direction == content.Upload:
			c, err = x.o.Extensions.Request(r.Run.Name, *m)
		default:
			c, err = x.o.Extensions.Answer(r.Run.Name, *m)
		}
		x.o.started(r, c.Starts)
	}
	switch {
	case err == nil && c.Block:
		x.ran(r, content.Block, nil)
		return c, false, true
	case err == nil:
		return c, true, false
	case extension.KindOf(err) == extension.NoFunction && !r.Run.Only:
		return c, false, false
	case x.o.Extensions != nil && x.o.Extensions.Watches(r.Run.Name):
		return c, false, false // its log says why
	case r.Run.Block:
		x.ran(r, content.Block, err)
		return c, false, true
	}
	x.ran(r, "", err)
	return c, false, false
}

// askRequest has the extensions look at a request, and changes it.
func (x *Exchange) askRequest(req *http.Request, host string) (blocked bool) {
	rules := x.asks(host, content.Upload, 0)
	if len(rules) == 0 {
		return false
	}
	m := extension.Message{URL: x.ev.scheme() + "://" + host + req.URL.RequestURI(), Method: req.Method, Headers: req.Header}
	none := req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0
	b := &heldBody{x: x, body: &req.Body, h: req.Header, length: req.ContentLength, sent: true}
	if none {
		m.Body = new(string)
	}
	defer b.pass()
	m = extension.Clean(m)
	for _, r := range rules {
		if r.Waits() {
			continue // what it stands behind did not succeed
		}
		c, ok, blocked := x.ask(r, &m, b)
		switch {
		case blocked:
			return true
		case !ok:
			continue
		case c.Reply:
			x.reply = answerOf(c)
			x.ran(r, content.Fake, nil)
			x.succeeded(r, c.Failed)
			return false
		}
		now, changed := c.Message, false
		if now.URL != m.URL {
			u, err := url.Parse(now.URL)
			if err != nil {
				continue // the host has read it
			}
			if u.Path == "" {
				u.Path = "/"
			}
			req.URL.Path, req.URL.RawPath, req.URL.RawQuery, req.URL.ForceQuery = u.Path, u.RawPath, u.RawQuery, u.ForceQuery
			changed = true
		}
		if now.Method != m.Method {
			req.Method, changed = now.Method, true
		}
		if setHeaders(req.Header, m.Headers, now.Headers) {
			changed = true
		}
		if now.Body == nil {
			now.Body = m.Body
		} else {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			x.wasBody(b.before(m.Body), true)
			req.Body, req.ContentLength = content.SetText(req.Header, c.Data, false), int64(len(c.Data))
			req.TransferEncoding, req.GetBody, req.Trailer = nil, nil, nil
			now.Headers = headersOf(req.Header)
			if len(c.Data) == 0 {
				req.Body = http.NoBody
			}
			changed = true
		}
		if x.method = req.Method; changed {
			x.ran(r, content.Replace, nil)
		}
		x.succeeded(r, c.Failed)
		m = now
	}
	return false
}

// askAnswer has the extensions look at an answer, and changes it.
func (x *Exchange) askAnswer(resp *http.Response, host string) (blocked bool) {
	if resp.StatusCode < 200 {
		return false // the beginning of another protocol
	}
	rules := x.asks(host, content.Download, x.status)
	if len(rules) == 0 {
		return false
	}
	m := extension.Message{URL: x.ev.scheme() + "://" + host + x.target.RequestURI(), Method: x.method, Status: resp.StatusCode, Headers: resp.Header}
	head := x.method == http.MethodHead
	b := &heldBody{x: x, body: &resp.Body, h: resp.Header, length: resp.ContentLength}
	defer b.pass()
	if head || !content.HasBody(resp.StatusCode) || resp.Body == nil || resp.Body == http.NoBody || resp.ContentLength == 0 {
		m.Body = new(string)
	}
	m = extension.Clean(m)
	for _, r := range rules {
		if r.Waits() {
			continue
		}
		c, ok, blocked := x.ask(r, &m, b)
		if blocked {
			return true
		} else if !ok {
			continue
		}
		now := c.Message
		changed := setHeaders(resp.Header, m.Headers, now.Headers)
		if now.Status != m.Status {
			resp.StatusCode, changed = now.Status, true
			resp.Status = strings.TrimSpace(strconv.Itoa(now.Status) + " " + http.StatusText(now.Status))
		}
		body := now.Body
		if now.Body == nil {
			now.Body = m.Body
		}
		if !content.HasBody(now.Status) && content.HasBody(m.Status) {
			body = new(string)
		}
		if body != nil && !head {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			x.wasBody(b.before(m.Body), false)
			resp.Body, resp.ContentLength = content.SetText(resp.Header, c.Data, true), int64(len(c.Data))
			if !content.HasBody(now.Status) {
				resp.Body, resp.ContentLength = http.NoBody, 0
				resp.Header.Del("Content-Length")
			}
			resp.TransferEncoding, resp.Uncompressed = nil, false
			if now.Format.Framed() && content.HasBody(now.Status) {
				// gRPC says in the trailers how it went: a length would leave them out.
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
			} else {
				resp.Trailer = nil
			}
			now.Headers = headersOf(resp.Header)
			changed = true
		}
		if changed {
			x.ran(r, content.Replace, nil)
		}
		x.succeeded(r, c.Failed)
		m = now
	}
	return false
}

// heldBody is a message's body, which is read once for all its extensions.
type heldBody struct {
	x      *Exchange
	body   *io.ReadCloser
	h      http.Header
	length int64
	sent   bool

	done bool
	err  error
	held int
	free func() // gives the room back

	proto protobuf.Format // the text stands for this
}

// making has one text for Protobuf made at a time, as that takes a multiple of
// its room meanwhile.
var making sync.Mutex

// protoFor is the text for a body or a message that is Protobuf, for
// extensions. false: they do not get it.
func protoFor(f protobuf.Format, b []byte, encoding string, most int) (string, bool) {
	making.Lock()
	defer making.Unlock()
	return f.Text(b, encoding, most)
}

// before is what is kept of the body that extensions got.
func (b *heldBody) before(text *string) *BeforeBody {
	was := bodyBefore(text)
	was.Protobuf = b.proto != protobuf.None
	return was
}

// read gives the text; nil: the extensions do not get it. An error: there was
// no room for it.
func (b *heldBody) read() (*string, error) {
	if b.done {
		return nil, b.err
	}
	b.done = true
	most, room := b.x.o.Extensions.Bodies()
	t := content.Texts{Most: most, Space: room, More: b.x.o.Decoder}
	if b.proto = protobuf.FormatOf(b.h.Get("Content-Type")); b.proto != protobuf.None {
		t.Data, t.Soon = true, b.proto.Framed()
		t.Make = func(raw []byte) (string, bool) {
			return protoFor(b.proto, raw, b.h.Get(b.proto.EncodingHeader()), most)
		}
	}
	text, ok, rest, held, err := t.Read(b.x.ctx, *b.body, b.h, b.length, b.sent)
	if *b.body, b.err = rest, err; held > 0 {
		b.held, b.free = held, sync.OnceFunc(func() { room.Give(held) })
		context.AfterFunc(b.x.ctx, b.free)
	}
	if !ok {
		return nil, err
	}
	return &text, nil
}

// pass has the room given back when what is held of the body, or of the one in
// its place, has been passed on.
func (b *heldBody) pass() {
	switch {
	case b.free == nil:
	case *b.body == nil || *b.body == http.NoBody:
		b.free()
	default:
		*b.body = &freeing{*b.body, b.held, b.free}
	}
}

type freeing struct {
	io.ReadCloser
	left int
	free func()
}

func (f *freeing) Read(p []byte) (int, error) {
	n, err := f.ReadCloser.Read(p)
	if f.left -= n; err != nil || f.left <= 0 {
		f.free()
	}
	return n, err
}

func (f *freeing) Close() error {
	f.free()
	return f.ReadCloser.Close()
}

// headersOf are headers as a script gets them.
func headersOf(h http.Header) map[string][]string {
	return extension.Clean(extension.Message{Headers: h}).Headers
}

// setHeaders makes the headers what an extension made of was. What it left as
// it was stays as it came, also what is not UTF-8.
func setHeaders(h http.Header, was, now map[string][]string) (changed bool) {
	drop := func(name string) {
		for k := range h {
			if strings.EqualFold(k, name) {
				delete(h, k)
			}
		}
	}
	for name := range was {
		if _, ok := now[name]; !ok {
			drop(name)
			changed = true
		}
	}
	for name, v := range now {
		if !slices.Equal(v, was[name]) {
			drop(name)
			h[http.CanonicalHeaderKey(name)] = slices.Clone(v)
			changed = true
		}
	}
	return changed
}

// answerOf is what an extension answers in the site's place.
func answerOf(c extension.Change) *content.Answer {
	a := &content.Answer{Status: c.Message.Status, Header: http.Header{}, Body: []byte(c.Data)}
	setHeaders(a.Header, nil, c.Message.Headers)
	if a.Header.Get("Content-Type") == "" && c.Message.Format != protobuf.None {
		a.Header.Set("Content-Type", "application/x-protobuf")
	}
	if a.Header.Get("Content-Type") == "" && len(a.Body) > 0 {
		a.Header.Set("Content-Type", content.GuessType(a.Body, false))
	}
	return a
}
