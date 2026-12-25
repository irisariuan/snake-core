package content

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// Fake is the action of a rule that answers a request itself, with Rule.Fake:
// the site never gets it. Its Direction is Upload.
const Fake = "fake"

// MaxDelay is the longest Answer.Delay.
const MaxDelay = time.Minute

// fakeScan is how much of a request's body is looked at for the text of a
// rule with the action Fake. It is kept until the answer is decided, on a phone
// for many requests at once.
const fakeScan = 256 << 10

// Answer is what a rule with the action Fake answers.
type Answer struct {
	Status int
	// Header has no headers that belong to the connection or the length of
	// the body (CheckHeader).
	Header http.Header
	Body   []byte
	// Vars: {url}, {host}, {path}, {query} and {method} in the headers and
	// the body are those of the request.
	Vars bool
	// Delay is waited before the answer.
	Delay time.Duration
	// Always: it is for every request with this path and method, whatever
	// is in it. The Pattern does not count.
	Always bool
}

// CheckHeader checks a header that an Answer is to have.
func CheckHeader(name, value string) error {
	switch http.CanonicalHeaderKey(name) {
	case "Connection", "Content-Length", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return fmt.Errorf("Snake sets the header %s itself", name)
	case "Content-Encoding":
		return errors.New("the body is sent as it is written: leave Content-Encoding out")
	}
	if !httpguts.ValidHeaderFieldName(name) {
		return fmt.Errorf("%q is not the name of a header", name)
	}
	if !httpguts.ValidHeaderFieldValue(value) {
		return fmt.Errorf("the header %s has a character that is not allowed", name)
	}
	return nil
}

// HasBody reports whether an answer with this status can have a body.
func HasBody(status int) bool {
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

// GuessType is the Content-Type of a body for which none was given.
func GuessType(body []byte, binary bool) string {
	b := bytes.TrimSpace(body)
	lo := strings.ToLower(string(b[:min(len(b), 64)]))
	switch {
	case binary:
		return http.DetectContentType(body)
	case len(b) > 0 && (b[0] == '{' || b[0] == '[') && json.Valid(b):
		return "application/json"
	case strings.HasPrefix(lo, "<?xml"):
		return "application/xml"
	case strings.HasPrefix(lo, "<!doctype html"), strings.HasPrefix(lo, "<html"), strings.HasPrefix(lo, "<body"), strings.HasPrefix(lo, "<h1"), strings.HasPrefix(lo, "<p"):
		return "text/html; charset=utf-8"
	}
	return "text/plain; charset=utf-8"
}

// Fakes reports whether one of the rules answers some request to a site
// itself, and whether one does so with every request: then the site is not
// needed.
func Fakes(rules []*Rule, name string) (some, all bool) {
	for _, r := range rules {
		if r.Action == Fake && r.Covers(name) {
			some = true
			all = all || r.Fake.Always && len(r.Methods) == 0 && r.Path == ""
		}
	}
	return some, all
}

// FakeFor returns the first of the rules that answers a request to a site
// itself; nil: none does. path is the one that was asked for, without the
// query. It may read some of the body and leaves req with all of it, unless a
// rule answers and the length of the body is not known. Without
// sized the length of the body is not known, and only what comes of it at once
// is looked at (peekWait). An error
// is that of a rule that blocks the body on its way.
func FakeFor(rules []*Rule, req *http.Request, host, path string, sized bool) (*Rule, error) {
	var body []byte
	read := false
	for _, r := range rules {
		if r.Action != Fake || !r.covers(Request{Host: host, Path: path, Method: req.Method}) {
			continue
		}
		hit := r.Fake.Always
		switch {
		case hit:
		case r.Where == URL:
			hit = r.matches([]byte("https://" + host + req.URL.RequestURI()))
		case r.Where == Headers:
			for k, vs := range req.Header {
				k = strings.ToLower(k)
				hit = hit || slices.ContainsFunc(vs, func(v string) bool { return r.matches([]byte(k + ": " + v)) })
			}
		case r.Where == Body:
			if !read {
				read = true
				var err error
				if body, err = peekBody(req, sized); err != nil {
					return nil, err
				}
			}
			hit = r.matches(body)
		}
		if hit {
			if a, ok := req.Body.(*ahead); ok && !sized {
				_ = a.Close() // nobody reads on
			}
			return r, nil
		}
	}
	return nil, nil
}

func (r *Rule) matches(b []byte) bool { return len(b) > 0 && len(r.all(b)) > 0 }

// peekBody returns the start of a request's body, decompressed, if it is text.
// The request keeps all of it.
func peekBody(req *http.Request, sized bool) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody || !TextLike(req.Header.Get("Content-Type")) {
		return nil, nil
	}
	var b []byte
	var err error
	if sized {
		b, err = io.ReadAll(io.LimitReader(req.Body, fakeScan))
		rest := io.Reader(req.Body)
		if err != nil {
			rest = failed{err}
		}
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), rest), req.Body}
	} else {
		a := readAhead(req.Context(), req.Body)
		req.Body = a
		b, err = a.peek(fakeScan, peekWait)
	}
	if errors.Is(err, ErrBlocked) {
		_ = req.Body.Close()
		return nil, err
	}
	dec, ok := decoder(req.Header.Get("Content-Encoding"), bytes.NewReader(b), nil)
	if !ok {
		return nil, nil
	}
	defer dec.Close()
	b, _ = io.ReadAll(io.LimitReader(dec, fakeScan)) // cut short, the start still counts
	return b, nil
}

type failed struct{ err error }

func (f failed) Read([]byte) (int, error) { return 0, f.err }

// Wait waits for the answer's Delay, no longer than ctx.
func (a *Answer) Wait(ctx context.Context) error {
	return wait(ctx, nil, a.Delay)
}

// Response is the answer to a request, which asked for target.
func (a *Answer) Response(req *http.Request, host string, target *url.URL) *http.Response {
	h, body := a.Header.Clone(), a.Body
	if h == nil {
		h = http.Header{}
	}
	if a.Vars {
		put := vars(req.Method, host, target, false)
		for _, vs := range h {
			for i := range vs {
				vs[i] = put.Replace(vs[i])
			}
		}
		if t := strings.ToLower(h.Get("Content-Type")); strings.Contains(t, "html") || strings.Contains(t, "xml") {
			put = vars(req.Method, host, target, true)
		}
		var filled atMost
		if _, err := put.WriteString(&filled, string(body)); err == nil {
			body = filled.Bytes()
		}
	}
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store") // it ends with the rule
	}
	if HasBody(a.Status) {
		h.Set("Content-Length", strconv.Itoa(len(body)))
	} else {
		body = nil
	}
	return &http.Response{StatusCode: a.Status, Status: strings.TrimSpace(strconv.Itoa(a.Status) + " " + http.StatusText(a.Status)),
		Proto: req.Proto, ProtoMajor: req.ProtoMajor, ProtoMinor: req.ProtoMinor, Request: req, Header: h,
		ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}
}

// atMost takes maxMore bytes: an answer that names a long address many times
// goes out with those names in place.
type atMost struct{ bytes.Buffer }

func (b *atMost) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxMore {
		return 0, bytes.ErrTooLarge
	}
	return b.Buffer.Write(p)
}

func (b *atMost) WriteString(s string) (int, error) {
	if b.Len()+len(s) > maxMore {
		return 0, bytes.ErrTooLarge
	}
	return b.Buffer.WriteString(s)
}

// vars puts a request's parts in. Whoever makes a link chooses them, and the
// answer counts as the site's own: so nothing in them can begin a tag, end a
// quoted text or a header line. markup: nor be a character reference, which
// could stand for one of these.
func vars(method, host string, u *url.URL, markup bool) *strings.Replacer {
	safe := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			switch c := s[i]; {
			case c == '&' && markup:
				b.WriteString("&amp;")
			case c <= ' ' || c >= 0x7f || strings.IndexByte("\"'<>\\`{}", c) >= 0:
				fmt.Fprintf(&b, "%%%02X", c)
			default:
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	path, query := safe(path), safe(u.RawQuery)
	all := path
	if query != "" {
		all += "?" + query
	}
	return strings.NewReplacer("{url}", "https://"+safe(host)+all, "{host}", safe(host), "{path}", path, "{query}", query, "{method}", safe(method))
}
