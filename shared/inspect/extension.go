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

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/extension"
)

// Extensions asks the extensions of the settings (extension.Host).
type Extensions interface {
	Request(name string, m extension.Message) (extension.Change, error)
	Answer(name string, m extension.Message) (extension.Change, error)
	Wants(name, function string) bool
	Room(size int64) (most int, free func(), ok bool)
}

// Extensions come before all other rules, which then apply to what they made
// of the message: a rule that blocks also blocks that. They get what the app
// and the site sent. Several for one message come one after the other.

var errNoExtensions = errors.New("extensions cannot be used here")

// asks are the extensions to ask about a message.
func (x *Exchange) asks(host, direction string, status int) (out []*content.Rule) {
	if x.faked && direction == content.Download {
		return nil
	}
	function := extension.OnRequest
	if direction == content.Download {
		function = extension.OnAnswer
	}
	for _, r := range x.pickAt(host, direction, content.Whole, status) {
		if r.Action == content.Extension && (r.Run.Only || x.o.Extensions == nil || x.o.Extensions.Wants(r.Run.Name, function)) {
			out = append(out, r)
		}
	}
	return out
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
		return m.Index == r.Index && m.Direction == r.Direction && m.Action == r.Action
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

// ask asks one extension about m. ok: it answered and does not block.
func (x *Exchange) ask(r *content.Rule, m extension.Message) (c extension.Change, ok, blocked bool) {
	err := errNoExtensions
	if e := x.o.Extensions; e != nil && r.Direction == content.Upload {
		c, err = e.Request(r.Run.Name, m)
	} else if e != nil {
		c, err = e.Answer(r.Run.Name, m)
	}
	switch {
	case err == nil && c.Block:
		x.ran(r, content.Block, nil)
		return c, false, true
	case err == nil:
		return c, true, false
	case extension.KindOf(err) == extension.NoFunction && !r.Run.Only:
		return c, false, false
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
	m := extension.Message{URL: "https://" + host + req.URL.RequestURI(), Method: req.Method, Headers: req.Header}
	none := req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0
	if none {
		m.Body = new(string)
	} else {
		m.Body, req.Body = x.text(req.Body, req.Header, req.ContentLength, true)
	}
	m = extension.Clean(m)
	for _, r := range rules {
		c, ok, blocked := x.ask(r, m)
		switch {
		case blocked:
			return true
		case !ok:
			continue
		case c.Reply:
			x.reply = answerOf(c.Message)
			x.ran(r, content.Fake, nil)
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
			req.Body, req.ContentLength = content.SetText(req.Header, *now.Body, false), int64(len(*now.Body))
			req.TransferEncoding, req.GetBody, req.Trailer = nil, nil, nil
			if *now.Body == "" {
				req.Body = http.NoBody
			}
			changed = true
		}
		if changed {
			x.ran(r, content.Replace, nil)
		}
		m = now
	}
	x.method = req.Method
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
	m := extension.Message{URL: "https://" + host + x.target.RequestURI(), Method: x.method, Status: resp.StatusCode, Headers: resp.Header}
	head := x.method == http.MethodHead
	if head || !content.HasBody(resp.StatusCode) || resp.Body == nil || resp.Body == http.NoBody {
		m.Body = new(string)
	} else {
		m.Body, resp.Body = x.text(resp.Body, resp.Header, resp.ContentLength, false)
	}
	m = extension.Clean(m)
	for _, r := range rules {
		c, ok, blocked := x.ask(r, m)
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
			resp.Body, resp.ContentLength = content.SetText(resp.Header, *body, true), int64(len(*body))
			if !content.HasBody(now.Status) {
				resp.Body, resp.ContentLength = http.NoBody, 0
				resp.Header.Del("Content-Length")
			}
			resp.TransferEncoding, resp.Trailer, resp.Uncompressed = nil, nil, false
			changed = true
		}
		if changed {
			x.ran(r, content.Replace, nil)
		}
		m = now
	}
	return false
}

// text reads a body for the extensions; nil: they do not get it.
func (x *Exchange) text(body io.ReadCloser, h http.Header, length int64, sent bool) (*string, io.ReadCloser) {
	if x.o.Extensions == nil {
		return nil, body
	}
	most, free, ok := x.o.Extensions.Room(length)
	if !ok {
		return nil, body
	}
	text, ok, body := content.ReadText(x.ctx, body, h, length, most, sent, x.o.Decoder)
	if !ok {
		free()
		return nil, body
	}
	context.AfterFunc(x.ctx, free) // it is in memory until it has been passed on
	return &text, body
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
func answerOf(m extension.Message) *content.Answer {
	a := &content.Answer{Status: m.Status, Header: http.Header{}}
	if m.Body != nil {
		a.Body = []byte(*m.Body)
	}
	setHeaders(a.Header, nil, m.Headers)
	if a.Header.Get("Content-Type") == "" && len(a.Body) > 0 {
		a.Header.Set("Content-Type", content.GuessType(a.Body, false))
	}
	return a
}
