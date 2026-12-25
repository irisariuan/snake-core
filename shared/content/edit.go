package content

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

// More actions, which look for no text (Rule.Pattern is empty).
const (
	Append = "append" // put Rule.Replace behind a body, or see Rule.Field
	Header = "header" // change a header, see Rule.Header
	Slow   = "slow"   // hold a message or pass it on slowly, see Rule.Slow
	// Extension has a script look at a message, see Rule.Run. The caller does
	// that (package inspect).
	Extension = "extension"
)

// Run is what the action Extension does.
type Run struct {
	Name  string // of the extension
	Block bool   // what it gives no answer for is blocked
	// Only: the rule is for requests alone, or for answers alone. Else an
	// extension without a function for one of them lets it pass.
	Only bool
}

// Whole in place of URL, Headers or Body is a message as such: for the action
// Slow, and for others on every message, whatever is in it (Rule.Pattern is
// empty).
const Whole = "whole"

// Request is what the rules for a message are picked by.
type Request struct {
	Host, Path string // the path as in the request, without the query
	Method     string
	// Query and Header are those that the app sent, whatever became of them.
	Query  Query
	Header http.Header
	// Status of the answer. 0: there is none yet, and rules that ask for one
	// do not apply; AnyStatus: they all do.
	Status int
	// Answer is the headers that came with the Status.
	Answer http.Header
}

// AnyStatus is a Request.Status not known yet.
const AnyStatus = -1

// Range is the statuses From to To.
type Range struct{ From, To int }

// Applies reports whether the rule is for a request, whatever is in it.
func (r *Rule) Applies(q Request) bool { return r.covers(q) }

// covers reports whether the rule is for a request.
func (r *Rule) covers(q Request) bool {
	if len(r.Methods) > 0 && !slices.Contains(r.Methods, strings.ToUpper(q.Method)) {
		return false
	}
	if len(r.Statuses) > 0 && q.Status != AnyStatus && !slices.ContainsFunc(r.Statuses, func(s Range) bool { return q.Status >= s.From && q.Status <= s.To }) {
		return false
	}
	return r.CoversPath(q.Host, q.Path) && r.has(q)
}

// edits reports whether the rule changes bodies.
func (r *Rule) edits() bool { return r.Action == Replace || r.Action == Append }

// What a HeaderEdit does.
const (
	SetHeader    = "set"
	AddHeader    = "add"
	DeleteHeader = "delete"
)

// HeaderEdit is what the action Header does.
type HeaderEdit struct {
	Do          string // SetHeader (in place of all with this name), AddHeader or DeleteHeader
	Name, Value string
}

// Check checks what a rule is to do with a header.
func (e HeaderEdit) Check() error {
	switch http.CanonicalHeaderKey(e.Name) {
	case "Host":
		return errors.New("the header Host says which site it is: use redirect: in the policy to lead a site elsewhere")
	case "Connection", "Content-Length", "Content-Encoding", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return fmt.Errorf("Snake sets the header %s itself", e.Name)
	}
	if !httpguts.ValidHeaderFieldName(e.Name) {
		return fmt.Errorf("%q is not the name of a header", e.Name)
	}
	if !httpguts.ValidHeaderFieldValue(e.Value) {
		return fmt.Errorf("the header %s has a character that is not allowed", e.Name)
	}
	return nil
}

// apply changes h and reports whether there was something to do.
func (e *HeaderEdit) apply(h http.Header) bool {
	k := http.CanonicalHeaderKey(e.Name)
	switch e.Do {
	case SetHeader:
		h[k] = []string{e.Value}
	case AddHeader:
		h[k] = append(slices.Clone(h[k]), e.Value)
	default:
		if _, ok := h[k]; !ok {
			return false
		}
		delete(h, k)
	}
	return true
}

// Blocks applies the picked rules for Whole to a message.
func Blocks(rules []*Rule, hit func(*Rule)) (blocked bool) {
	for _, r := range rules {
		if r.Action == Slow || r.Action == Extension {
			continue
		}
		hit(r)
		if r.Action == Block {
			return true
		}
	}
	return false
}

// Pace is what the action Slow does to a message.
type Pace struct {
	Delay time.Duration // before it is passed on, at most MaxDelay
	Rate  int64         // bytes of its body a second; 0: as fast as they come
}

// Slows is the first of the picked rules for Whole that slows; nil: none does.
func Slows(rules []*Rule) *Rule {
	if i := slices.IndexFunc(rules, func(r *Rule) bool { return r.Action == Slow }); i >= 0 {
		return rules[i]
	}
	return nil
}

// Wait waits for the Delay, no longer than ctx.
func (p *Pace) Wait(ctx context.Context) error { return wait(ctx, nil, p.Delay) }

// wait waits for d, no longer than ctx or until closed.
func wait(ctx context.Context, closed <-chan struct{}, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-closed:
		return http.ErrBodyReadAfterClose
	}
}

// EarlyBody is how much of a request's body Early reads.
const EarlyBody = 64 << 10

// Early is Wait for a request with a body: net/http notices that the app has
// gone only once the body is read, so its start is read meanwhile. The request
// goes on with the body returned. A body that takes longer than the Delay goes
// on over HTTP/1.1 even if the app has gone.
func (p *Pace) Early(ctx context.Context, body io.ReadCloser) (io.ReadCloser, error) {
	if p.Delay <= 0 || body == nil || body == http.NoBody {
		return body, p.Wait(ctx)
	}
	until := time.Now().Add(p.Delay)
	a := readAhead(ctx, body)
	_, _ = a.peek(EarlyBody+1, p.Delay) // what went wrong is read again
	return a, wait(ctx, nil, time.Until(until))
}

// Body passes a body on at the Rate.
func (p *Pace) Body(ctx context.Context, body io.ReadCloser) io.ReadCloser {
	if p.Rate <= 0 || body == nil || body == http.NoBody {
		return body
	}
	return &slowBody{ReadCloser: body, ctx: ctx, rate: p.Rate, closed: make(chan struct{})}
}

type slowBody struct {
	io.ReadCloser
	ctx    context.Context
	rate   int64
	due    time.Time // when the bytes so far have taken their time
	closed chan struct{}
	once   sync.Once
}

func (s *slowBody) Read(p []byte) (int, error) {
	// A tenth of a second at once: more would come in jerks.
	n, err := s.ReadCloser.Read(p[:min(int64(len(p)), max(s.rate/10, 1))])
	if n > 0 {
		now := time.Now()
		if s.due.Before(now) {
			s.due = now
		}
		s.due = s.due.Add(time.Duration(float64(n) / float64(s.rate) * float64(time.Second)))
		if werr := wait(s.ctx, s.closed, s.due.Sub(now)); werr != nil {
			return 0, werr
		}
	}
	return n, err
}

func (s *slowBody) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.ReadCloser.Close()
}

// Apply puts a whole text through the picked rules for bodies. The error is
// ErrBlocked where one blocks it.
func Apply(rules []*Rule, text []byte, hit func(*Rule)) ([]byte, error) {
	var out bytes.Buffer
	c := newChain(rules, hit, func(b []byte) error { out.Write(b); return nil })
	defer c.free()
	if err := c.write(text); err != nil {
		return nil, err
	}
	if err := c.close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// behind is the stage of an Append rule for a text.
func behind(r *Rule, hit func(*Rule), cut *bool, out func([]byte) error) func([]byte, bool) error {
	return func(p []byte, eof bool) error {
		if len(p) > 0 {
			if err := out(p); err != nil {
				return err
			}
		}
		if !eof || *cut {
			return nil
		}
		hit(r)
		return out([]byte(r.Replace))
	}
}
