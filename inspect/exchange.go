package inspect

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/content"
)

// ErrBlocked ends a message a rule blocked.
var ErrBlocked = content.ErrBlocked

// Match is one rule's matches in one message.
type Match struct {
	Rule      string `json:"rule"`
	Index     int    `json:"index"`
	Direction string `json:"direction"`
	Where     string `json:"where"`
	Action    string `json:"action"`
	Count     int    `json:"count"`
}

// Event is one request and its answer, for the live viewer.
type Event struct {
	ID uint64 `json:"id"`
	// Seq is larger the later the event changed (Hub.After).
	Seq     uint64     `json:"seq"`
	Time    time.Time  `json:"time"`
	App     config.App `json:"app"`
	Host    string     `json:"host"`
	Proto   string     `json:"proto"`
	Method  string     `json:"method"`
	Path    string     `json:"path"`
	Status  int        `json:"status,omitempty"`
	Sent    int64      `json:"sent"`     // body bytes the app sent
	Recv    int64      `json:"received"` // body bytes the site answered
	Millis  int64      `json:"ms"`
	Done    bool       `json:"done"`
	Blocked string     `json:"blocked,omitempty"` // "upload" or "download"
	Edited  bool       `json:"edited,omitempty"`
	Matches []Match    `json:"matches,omitempty"`
	Error   string     `json:"error,omitempty"`
	// HasContent: the fields below were kept. A list leaves them out.
	HasContent  bool     `json:"has_content,omitempty"`
	ReqHeaders  []string `json:"req_headers,omitempty"`
	RespHeaders []string `json:"resp_headers,omitempty"`
	ReqBody     string   `json:"req_body,omitempty"`
	RespBody    string   `json:"resp_body,omitempty"`
}

// Exchange inspects one request and its answer.
type Exchange struct {
	set     *Set
	hub     *Hub
	content bool
	path    string // the request's path, as the app asked for it

	mu sync.Mutex
	ev Event
}

// Begin starts an exchange. set may be nil (viewer only).
func Begin(set *Set, hub *Hub, app config.App, host, proto string) *Exchange {
	x := &Exchange{set: set, hub: hub, content: hub.content()}
	x.ev = Event{ID: hub.id.Add(1), Time: time.Now(), App: app, Host: host, Proto: proto, HasContent: x.content}
	return x
}

func (x *Exchange) hit(r *content.Rule) {
	x.hub.count(r.Action)
	x.mu.Lock()
	defer x.mu.Unlock()
	for i := range x.ev.Matches {
		if m := &x.ev.Matches[i]; m.Index == r.Index && m.Direction == r.Direction {
			m.Count++
			return
		}
	}
	x.ev.Matches = append(x.ev.Matches, Match{Rule: r.Label(), Index: r.Index, Direction: r.Direction,
		Where: r.Where, Action: r.Action, Count: 1})
	switch r.Action {
	case config.ContentReplace:
		x.ev.Edited = true
	case config.ContentBlock:
		x.ev.Blocked = r.Direction
	}
}

func (x *Exchange) publish() {
	x.mu.Lock()
	ev := x.ev
	ev.Matches = append([]Match(nil), ev.Matches...)
	x.mu.Unlock()
	if len(ev.Matches) == 0 && !x.hub.Watching() {
		return // nobody asked for it
	}
	x.hub.publish(ev)
}

// pathMax is how much of an address the viewer keeps: one can be as long as
// all the headers may be.
const pathMax = 4 << 10

func shorten(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.Clone(s[:most]) + "…"
}

// edits reports whether a rule may change the answer's body.
func (x *Exchange) edits(host string) bool {
	for _, r := range x.set.pick(host, x.path, config.ContentDownload, config.ContentBody) {
		if r.Action == config.ContentReplace {
			return true
		}
	}
	return false
}

// AcceptEncoding leaves the encodings of an Accept-Encoding header that a
// body can be matched in: those package content knows by itself. (Others
// need far more memory to undo, too much for a phone.)
func AcceptEncoding(values []string) string {
	var out []string
	for _, v := range strings.Split(strings.Join(values, ","), ",") {
		v = strings.TrimSpace(v)
		name, _, _ := strings.Cut(v, ";")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip", "x-gzip", "deflate", "identity":
			out = append(out, v)
		}
	}
	if out == nil {
		return "identity"
	}
	return strings.Join(out, ", ")
}

// Request applies the upload rules to the request's address and headers.
// It may change req.URL's path and query and req.Header. blocked: answer
// the app with Blocked and do not contact the site.
func (x *Exchange) Request(req *http.Request, host string) (blocked bool) {
	x.mu.Lock()
	x.ev.Method = shorten(req.Method, 32)
	x.ev.Path = shorten(req.URL.RequestURI(), pathMax)
	// Rules with a path go by the path the app asked for, also after
	// a rule rewrote the address.
	x.path = req.URL.Path
	if x.path == "" {
		x.path = "/"
	}
	x.mu.Unlock()
	blocked = content.EditURL(x.set.pick(host, x.path, config.ContentUpload, config.ContentURL), req.URL, host, x.hit) ||
		content.EditHeaders(x.set.pick(host, x.path, config.ContentUpload, config.ContentHeaders), req.Header, x.hit)
	x.mu.Lock()
	if blocked {
		x.ev.Blocked = config.ContentUpload
	}
	if x.content {
		x.ev.ReqHeaders = content.HeaderLines(req.Header)
	}
	x.mu.Unlock()
	if v := req.Header.Values("Accept-Encoding"); len(v) > 0 && !blocked {
		req.Header.Set("Accept-Encoding", AcceptEncoding(v))
	}
	if !blocked && x.edits(host) {
		// The answer is to come whole, to be changed, not from what the
		// app keeps of an earlier one.
		for _, k := range []string{"If-None-Match", "If-Modified-Since", "If-Range", "Range"} {
			req.Header.Del(k)
		}
	}
	if !blocked && req.Body != nil && req.Body != http.NoBody {
		rules := x.set.pick(host, x.path, config.ContentUpload, config.ContentBody)
		if p := content.NewPlan(rules, req.Header, x.content, nil, x.hit); p != nil {
			enc := req.Header.Get("Content-Encoding")
			if p.Edits {
				req.Header.Del("Content-Encoding")
				req.Header.Del("Content-Length")
				req.Header.Del("Content-MD5")
				req.Header.Del("Digest")
				req.ContentLength = -1
			}
			req.Body = p.Wrap(&countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu}, enc, func() {
				if b, ok := p.Captured(); ok {
					x.mu.Lock()
					x.ev.ReqBody = b
					x.mu.Unlock()
				}
			})
		} else {
			req.Body = &countBody{rc: req.Body, n: &x.ev.Sent, mu: &x.mu}
		}
	}
	x.publish()
	return blocked
}

// Response applies the download rules to the answer's headers and wraps
// its body. blocked: do not pass the answer on.
func (x *Exchange) Response(resp *http.Response, host string) (blocked bool) {
	blocked = content.EditHeaders(x.set.pick(host, x.path, config.ContentDownload, config.ContentHeaders), resp.Header, x.hit)
	x.mu.Lock()
	x.ev.Status = resp.StatusCode
	if blocked {
		x.ev.Blocked = config.ContentDownload
	}
	if x.content {
		x.ev.RespHeaders = content.HeaderLines(resp.Header)
	}
	x.mu.Unlock()
	if blocked {
		x.Finish(nil)
		return true
	}
	// A switch of protocols (WebSocket) is relayed as bytes afterwards.
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		x.Finish(nil)
		return false
	}
	body := &countBody{rc: resp.Body, n: &x.ev.Recv, mu: &x.mu}
	rules := x.set.pick(host, x.path, config.ContentDownload, config.ContentBody)
	if p := content.NewPlan(rules, resp.Header, x.content, nil, x.hit); p != nil {
		enc := resp.Header.Get("Content-Encoding")
		if p.Edits {
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
			resp.Header.Del("Content-MD5")
			resp.Header.Del("Digest")
			resp.Header.Del("Accept-Ranges")
			if p.Replaces {
				// Nor is the changed one to be kept once the rule is gone.
				resp.Header.Del("ETag")
				resp.Header.Del("Last-Modified")
				resp.Header.Set("Cache-Control", "no-store")
			} else {
				content.WeakETag(resp.Header)
			}
			resp.ContentLength = -1
			resp.Uncompressed = false
		}
		resp.Body = p.Wrap(body, enc, func() {
			if b, ok := p.Captured(); ok {
				x.mu.Lock()
				x.ev.RespBody = b
				x.mu.Unlock()
			}
			x.Finish(nil)
		})
		return false
	}
	body.end = func(err error) { x.Finish(nil) }
	resp.Body = body
	return false
}

// Finish ends the exchange (once).
func (x *Exchange) Finish(err error) {
	x.mu.Lock()
	if x.ev.Done {
		x.mu.Unlock()
		return
	}
	x.ev.Done = true
	x.ev.Millis = time.Since(x.ev.Time).Milliseconds()
	if err != nil {
		x.ev.Error = err.Error()
	}
	x.mu.Unlock()
	x.publish()
}

// countBody counts a body's bytes and reports its end.
type countBody struct {
	rc interface {
		Read([]byte) (int, error)
		Close() error
	}
	n     *int64
	mu    *sync.Mutex
	end   func(error)
	ended sync.Once
}

func (c *countBody) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		*c.n += int64(n)
		c.mu.Unlock()
	}
	if err != nil {
		c.finish(err)
	}
	return n, err
}

func (c *countBody) finish(err error) {
	c.ended.Do(func() {
		if c.end != nil {
			c.end(err)
		}
	})
}

func (c *countBody) Close() error {
	err := c.rc.Close()
	c.finish(nil)
	return err
}
