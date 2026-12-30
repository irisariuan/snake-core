package content

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// TextLike reports whether a Content-Type is text a rule can sensibly
// match: text, JSON, XML, scripts and forms. Media and archives are not.
func TextLike(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	switch {
	case mt == "":
		return false
	case strings.HasPrefix(mt, "text/"):
		return true
	case strings.HasSuffix(mt, "+json"), strings.HasSuffix(mt, "+xml"):
		return true
	}
	if lines(mt) {
		return true
	}
	switch mt {
	case "application/json", "application/xml", "application/javascript", "application/x-javascript",
		"application/ecmascript", "application/x-www-form-urlencoded", "application/graphql",
		"application/x-ndjson", "application/manifest+json", "image/svg+xml":
		return true
	}
	return false
}

// lines reports whether a media type is of JSON texts one after the other, by
// the names that are used beside application/x-ndjson.
func lines(mt string) bool {
	switch mt {
	case "application/ndjson", "application/jsonl", "application/x-jsonlines", "application/json-seq":
		return true
	}
	return false
}

// Protobuf reports whether a Content-Type is of Protocol Buffers, as a message
// by itself (RFC 9996 and its older names, and application/proto of Connect) or
// in the frames of gRPC, gRPC-Web or Connect. Only rules with a Field change
// such a body, no rule looks for a text in it. What says that it is JSON is TextLike.
func Protobuf(contentType string) bool {
	return protobuf.FormatOf(contentType) != protobuf.None
}

// Decoder decompresses one more encoding (in lower case), besides gzip and
// deflate; nil: not one it knows. It is also asked with r nil, and must not
// read from r before the first Read (see Lazy).
type Decoder func(encoding string, r io.Reader) io.ReadCloser

// Lazy opens a decoder at the first Read: decoders read their header when
// created.
func Lazy(open func() (io.ReadCloser, error)) io.ReadCloser { return &lazyReader{open: open} }

// decoder returns a reader of the decompressed body for a
// Content-Encoding value; ok is false for an encoding that is not known
// (or several at once), which is then not matched. more: see NewPlan.
func decoder(encoding string, r io.Reader, more Decoder) (rc io.ReadCloser, ok bool) {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	switch encoding {
	case "", "identity":
		return io.NopCloser(r), true
	case "gzip", "x-gzip":
		return &gzipReader{src: r}, true
	case "deflate":
		// "deflate" is the zlib format by the standard; some servers
		// send the raw stream. The first byte tells them apart.
		return Lazy(func() (io.ReadCloser, error) {
			br := &peekReader{r: r}
			b, err := br.peek()
			if err != nil {
				return nil, err
			}
			if b&0x0f == 8 { // zlib header: compression method 8
				return zlib.NewReader(br)
			}
			return flate.NewReader(br), nil
		}), true
	}
	if more != nil && more(encoding, nil) != nil {
		return Lazy(func() (io.ReadCloser, error) {
			pr := &peekReader{r: r}
			if _, err := pr.peek(); err != nil {
				return nil, err // io.EOF: an empty body, whatever it is said to be
			}
			return more(encoding, pr), nil
		}), true
	}
	return nil, false
}

// gzipReader reads the members of a gzip body and, as browsers do, ignores
// what follows them and is none. A body that was cut is not taken for that.
type gzipReader struct {
	src io.Reader
	in  *lastErr // on src
	br  *bufio.Reader
	zr  *gzip.Reader
	end bool // of a member
	err error
}

func (g *gzipReader) Read(p []byte) (int, error) {
	if g.err == nil && g.zr == nil {
		g.in = &lastErr{r: g.src}
		g.br = bufio.NewReader(g.in)
		if g.zr, g.err = gzip.NewReader(g.br); g.err == nil {
			g.zr.Multistream(false)
		}
	}
	for g.err == nil {
		if g.end {
			g.end = false
			g.next()
			continue
		}
		var n int
		if n, g.err = g.zr.Read(p); g.err == io.EOF {
			g.end, g.err = true, nil // looked for only now that p is on its way
		}
		if n > 0 {
			return n, nil
		}
	}
	return 0, g.err
}

// next begins the next member, or ends the body.
func (g *gzipReader) next() {
	if g.zr.Reset(g.br) == nil {
		g.zr.Multistream(false)
		return
	}
	if g.in.err == nil { // more is to come: read, the connection stays usable
		_, _ = io.CopyN(io.Discard, g.br, 64<<10)
	}
	if g.err = g.in.err; g.err == nil {
		g.err = io.EOF
	}
}

// lastErr remembers how reading r ended.
type lastErr struct {
	r   io.Reader
	err error
}

func (l *lastErr) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if err != nil {
		l.err = err
	}
	return n, err
}

func (g *gzipReader) Close() error { return nil }

type lazyReader struct {
	open func() (io.ReadCloser, error)
	rc   io.ReadCloser
	err  error
}

func (l *lazyReader) Read(p []byte) (int, error) {
	if l.rc == nil && l.err == nil {
		if l.rc, l.err = l.open(); l.err != nil {
			l.rc = nil // may be a nil *gzip.Reader, which cannot be closed
		}
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.rc.Read(p)
}

func (l *lazyReader) Close() error {
	if l.rc != nil {
		return l.rc.Close()
	}
	return nil
}

type peekReader struct {
	r    io.Reader
	b    [1]byte
	have bool
}

func (p *peekReader) peek() (byte, error) {
	if _, err := io.ReadFull(p.r, p.b[:]); err != nil {
		return 0, err
	}
	p.have = true
	return p.b[0], nil
}

func (p *peekReader) Read(b []byte) (int, error) {
	if p.have && len(b) > 0 {
		p.have = false
		b[0] = p.b[0]
		return 1, nil
	}
	return p.r.Read(b)
}

// CaptureLimit is how much of a body is kept to be shown.
const CaptureLimit = 64 << 10

// StreamLimit is the same for one that Streams: what comes last is what a
// person waits for, and much of it is only wrapping.
const StreamLimit = 256 << 10

// Most is about how much of a blocked body is worth reading for the plan.
func (p *Plan) Most() int64 {
	if p.kept != nil {
		if p.kept.most < 0 {
			return math.MaxInt64
		}
		return p.kept.most + 1
	}
	if p.room != nil {
		return int64(p.room.most) + 1
	}
	if p.stream > 0 {
		return int64(p.stream) + 1
	}
	return CaptureLimit + 1
}

// Room bounds the pictures that are being kept while they come: many come at
// once. The zero value keeps none.
type Room struct {
	most int // bytes of one
	left atomic.Int64
}

// Open has pictures of up to most bytes kept, and in bytes of them at once.
func (r *Room) Open(most, in int) {
	r.most = most
	r.left.Store(int64(in))
}

func (r *Room) take(n int) bool {
	if r.left.Add(-int64(n)) >= 0 {
		return true
	}
	r.give(n)
	return false
}

func (r *Room) give(n int) { r.left.Add(int64(n)) }

// NewPicture returns the plan for a picture, which passes untouched while a
// copy is kept for the viewer: all of it or nothing, as a part shows nothing.
// nil: these headers are not of one, or it is too large.
func NewPicture(h http.Header, room *Room, more Decoder) *Plan {
	mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	if room.most == 0 || h.Get("Content-Range") != "" || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(mt)), "image/") || TextLike(mt) {
		return nil
	}
	size, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	if err != nil {
		size = -1
	} else if size > int64(room.most) {
		return nil
	}
	if _, ok := decoder(h.Get("Content-Encoding"), nil, more); !ok {
		return nil
	}
	return &Plan{more: more, hit: func(*Rule) {}, capture: &bytes.Buffer{}, room: room, size: size}
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// Plan is what to do with one body.
type Plan struct {
	// Edits: the body is sent on decompressed, and rewritten if Replaces.
	// The headers have to follow, see Headers.
	Edits    bool
	Replaces bool // a rule replaces
	// through: the body goes through the rules on its way, because one
	// replaces or blocks. Otherwise they get a copy.
	through bool
	// Length is the message's, or -1. The caller sets it.
	Length int64
	// Protobuf: what is Captured is that (see Protobuf) and no text. The caller
	// sets it, unless rules change it.
	Protobuf bool
	format   protobuf.Format // of what rules change; else None
	frames   string          // what its frames are compressed with
	rules    []*Rule
	more     Decoder
	capture  *bytes.Buffer
	// kept takes the place of capture (KeepIn).
	kept *Kept
	// tried is what came, as a rule may block it: then it is what the viewer
	// shows, as capture is without the part that matched.
	tried *Plan
	// came is the start of what came, where a rule may change it (Came).
	came    *Plan
	changed atomic.Bool // one did
	cut     bool        // capture is not all of it
	room    *Room       // a picture's: capture took this much of it
	size    int64       // what the picture's headers say, or -1
	whole   bool        // see Whole
	read    bool        // it was decompressed to its end
	hit     func(*Rule)
	stream  int        // of one that Streams, how much is captured; else 0
	mu      sync.Mutex // capture, cut and kept, which SoFar reads meanwhile
}

// NewPlan decides how a body with these headers is handled by the picked
// rules; nil: it passes untouched. capture keeps its start, for the viewer.
// hit is called once per match, also from another goroutine. more knows
// further encodings, and may be nil.
func NewPlan(rules []*Rule, h http.Header, capture bool, more Decoder, hit func(*Rule)) *Plan {
	rules = fitting(rules, h)
	format := protobuf.FormatOf(h.Get("Content-Type"))
	if format != protobuf.None {
		if rules = forProtobuf(rules); len(rules) == 0 {
			return nil
		}
	} else if (len(rules) == 0 && !capture) || !TextLike(h.Get("Content-Type")) {
		return nil
	}
	if _, ok := decoder(h.Get("Content-Encoding"), nil, more); !ok {
		return nil
	}
	p := &Plan{rules: rules, more: more, Length: -1, format: format, Protobuf: format != protobuf.None}
	if format.Framed() {
		p.frames = strings.ToLower(strings.TrimSpace(h.Get(format.EncodingHeader())))
	}
	p.hit = func(r *Rule) {
		if r.edits() {
			p.changed.Store(true)
		}
		hit(r)
	}
	for _, r := range rules {
		p.Replaces = p.Replaces || r.edits()
		p.through = p.through || r.edits() || r.Action == Block
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))) {
	case "", "identity":
		p.Edits = p.Replaces
	default: // which of the compressed bytes hold a match is not known
		p.Edits = p.through
	}
	if capture {
		p.capture, p.stream = &bytes.Buffer{}, streamLimit(h)
		if p.Replaces {
			p.came = &Plan{capture: &bytes.Buffer{}, stream: p.stream}
		}
		for _, r := range rules {
			if r.Action == Block {
				p.tried = &Plan{capture: &bytes.Buffer{}, stream: p.stream}
				break
			}
		}
	}
	return p
}

// NewCopy returns the plan for a body of any kind, which passes untouched
// while a copy of its start is kept, or more of it (KeepIn); nil: its encoding
// is not known.
func NewCopy(h http.Header, more Decoder) *Plan {
	if _, ok := decoder(h.Get("Content-Encoding"), nil, more); !ok {
		return nil
	}
	return &Plan{more: more, hit: func(*Rule) {}, capture: &bytes.Buffer{}, Length: -1, stream: streamLimit(h)}
}

func streamLimit(h http.Header) int {
	if Streams(h.Get("Content-Type")) {
		return StreamLimit
	}
	return 0
}

// LimitStream has only so much captured of a body that Streams, in place of
// StreamLimit. It is called before Wrap.
func (p *Plan) LimitStream(most int) {
	for _, q := range []*Plan{p, p.tried, p.came} {
		if q != nil && q.stream > 0 {
			q.stream = most
		}
	}
}

// KeepIn has a plan that captures keep up to most bytes (below 0: all) in a
// store instead of its start in memory. It is called before Wrap.
// turn is s.Turn of the time the bodies may be kept from.
func (p *Plan) KeepIn(s *Store, most int64, turn uint64) {
	for _, q := range []*Plan{p, p.tried} {
		if q != nil && q.capture != nil {
			q.kept, q.capture = s.New(most, turn), nil
		}
	}
}

// Kept is what KeepIn's store has of the body, once it has ended (Wrap's
// done); nil without one. The caller calls its Done and removes it.
func (p *Plan) Kept() *Kept {
	if p.tried != nil && p.tried.kept != nil && p.tried.kept != p.kept {
		p.tried.kept.Remove()
	}
	return p.kept
}

// fitting is the rules without those that cannot be for a body with these
// headers: a part of a body is no document and may not have the end.
func fitting(rules []*Rule, h http.Header) []*Rule {
	if h.Get("Content-Range") == "" {
		return rules
	}
	return slices.DeleteFunc(slices.Clone(rules), func(r *Rule) bool { return r.Field != nil || r.Action == Append })
}

// Captured is the start of the body, once it has ended (Wrap's done).
func (p *Plan) Captured() (_ string, ok bool) {
	if p.capture == nil || p.room != nil {
		return "", false
	}
	return p.capture.String(), true
}

// SoFar is what is kept of a body that is still coming: the start of its text
// (or Protobuf), or the store's part of it. Neither: there is nothing to show
// yet. It may be called at any time.
func (p *Plan) SoFar() (text string, cut bool, kept *Kept) {
	if p.room != nil {
		return "", false, nil // a part of a picture shows nothing
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.kept != nil:
		return "", false, p.kept
	case p.capture == nil:
		return "", false, nil
	}
	return p.capture.String(), p.cut, nil
}

// CameSoFar is Came of a body that is still coming.
func (p *Plan) CameSoFar() (text string, ok bool) {
	if p.came == nil || !p.changed.Load() {
		return "", false
	}
	text, _, _ = p.came.SoFar()
	return text, true
}

// Streams reports whether a Content-Type is of a body that is made to come bit
// by bit, for as long as there is something to say.
func Streams(contentType string) bool {
	mt, _, _ := strings.Cut(contentType, ";")
	switch mt = strings.ToLower(strings.TrimSpace(mt)); mt {
	case "text/event-stream", "application/x-ndjson", "application/stream+json", "multipart/x-mixed-replace":
		return true
	}
	return lines(mt) || strings.HasPrefix(mt, "application/connect+") // unary calls have no "connect+"
}

// Came is the start of the body as it came, once it has ended (Wrap's done).
// cut: it was longer. ok is false if no rule changed it.
func (p *Plan) Came() (text string, cut, ok bool) {
	if p.came == nil || !p.changed.Load() {
		return "", false, false
	}
	return p.came.capture.String(), p.came.cut || !p.whole, true
}

// Cut reports whether Captured is less than the whole body.
func (p *Plan) Cut() bool { return p.cut }

// Whole reports whether the body came to its end, or to where a rule blocked
// it (Wrap's done). One that was broken off, or cannot be decompressed, did
// not, and what is kept is not all of it.
func (p *Plan) Whole() bool { return p.whole }

// Picture is what NewPicture's plan kept (Wrap's done), nil if it was too
// large or did not come to its end. It is asked once: the picture is the caller's then.
func (p *Plan) Picture() []byte {
	if p.room == nil {
		return nil
	}
	var b []byte
	if p.whole {
		b = p.capture.Bytes()
	}
	if cap(b) > len(b)+len(b)/8 {
		b = bytes.Clone(b)
	}
	p.drop()
	return b
}

func (p *Plan) drop() {
	p.room.give(p.capture.Len())
	p.capture = &bytes.Buffer{}
}

func (p *Plan) keep(b []byte) {
	if p.kept != nil {
		_, _ = p.kept.Write(b) // may wait for the disk
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.room != nil {
		if p.cut {
			return
		}
		if p.capture.Len()+len(b) > p.room.most || !p.room.take(len(b)) {
			p.cut = true
			p.drop()
			return
		}
		p.capture.Write(b)
		return
	}
	most := CaptureLimit
	if p.stream > 0 {
		most = p.stream
	}
	p.cut = p.cut || p.capture != nil && p.capture.Len()+len(b) > most
	if p.capture != nil && p.capture.Len() < most {
		p.capture.Write(b[:min(len(b), most-p.capture.Len())])
	}
}

// Headers changes the headers of an answer whose body the plan edits: those
// that no longer hold go.
func (p *Plan) Headers(h http.Header) { edited(h, p.Replaces) }

func edited(h http.Header, replaces bool) {
	for _, k := range []string{"Content-Encoding", "Content-Length", "Content-MD5", "Digest", "Accept-Ranges"} {
		h.Del(k)
	}
	if replaces {
		// Nor is the changed answer to be kept once the rule is gone.
		h.Del("ETag")
		h.Del("Last-Modified")
		h.Set("Cache-Control", "no-store")
	} else if t := h.Get("ETag"); t != "" && !strings.HasPrefix(t, "W/") {
		h.Set("ETag", "W/"+t) // the same content, but not the same bytes
	}
}

// Ask changes the headers of a request so that the picked rules for its answer
// can apply.
func Ask(rules []*Rule, req *http.Request) {
	if req.Method != http.MethodGet {
		return // in others, conditions guard what is stored at the site
	}
	h := req.Header
	if slices.ContainsFunc(rules, func(r *Rule) bool { return len(r.Answered) > 0 }) {
		// That nothing has changed is said without most of the headers.
		h.Del("If-None-Match")
		h.Del("If-Modified-Since")
	}
	switch h.Get("Sec-Fetch-Dest") {
	case "audio", "font", "image", "video":
		return // no text
	}
	for _, r := range rules {
		if r.Where != Body && r.Action != Extension {
			continue
		}
		if !r.edits() && r.Action != Block && r.Action != Extension {
			continue
		}
		// A part of a compressed body cannot be read, and several parts come
		// as one body that is no text. (One part is left: it may be of a
		// video, and players insist on parts.)
		if v := h.Get("Range"); strings.Contains(v, ",") {
			h.Del("Range")
			h.Del("If-Range")
		} else if v != "" {
			h.Set("Accept-Encoding", "identity")
		}
		if r.edits() || r.Action == Extension {
			// Not what the app keeps of an earlier answer.
			h.Del("If-None-Match")
			h.Del("If-Modified-Since")
		}
	}
}

// Wrap returns the body to send on in place of body, which came with this
// Content-Encoding. If a rule replaces or blocks, only what the rules let
// through is read from it, and a Read fails with ErrBlocked where one blocks
// it; otherwise the original bytes are, matched on their way. done is called
// once, at its end.
func (p *Plan) Wrap(body io.ReadCloser, encoding string, done func()) io.ReadCloser {
	if p.through {
		in := &counter{r: body}
		dec, _ := decoder(encoding, in, p.more)
		e := &editBody{plan: p, src: body, in: in, dec: dec, done: done}
		e.chain = chainOf(p.rules, p.format, p.frames, p.hit, func(b []byte) error {
			p.keep(b)
			e.out.Write(b)
			return nil
		})
		return e
	}
	pr, pw := io.Pipe()
	t := &tapBody{plan: p, src: body, pw: pw, finished: make(chan struct{}), done: done}
	go func() {
		defer close(t.finished)
		dec, _ := decoder(encoding, pr, p.more)
		defer dec.Close()
		ch := newChain(p.rules, p.hit, func(b []byte) error { p.keep(b); return nil })
		bp := bufs.Get().(*[]byte)
		defer bufs.Put(bp)
		buf := *bp
		total := 0
		for {
			n, err := dec.Read(buf)
			if n > 0 {
				_ = ch.write(buf[:n]) // no rule blocks
				if total += n; err == nil && p.enough(total) {
					// Enough matched: the rest is not even decompressed.
					_ = ch.close()
					_, _ = io.Copy(io.Discard, pr)
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					p.read = true
					_ = ch.close()
				} else if p.room != nil && !p.cut {
					p.cut = true
					p.drop()
				}
				// The rest is passed without being matched.
				_, _ = io.Copy(io.Discard, pr)
				return
			}
		}
	}()
	return t
}

// enough: neither the rules nor the viewer need more than total bytes.
func (p *Plan) enough(total int) bool {
	switch {
	case p.room != nil:
		return p.cut
	case p.kept != nil:
		return (len(p.rules) == 0 || total >= ScanLimit) && p.kept.full()
	}
	return total >= ScanLimit || len(p.rules) == 0 && p.cut
}

// editBody reads the decompressed body through the rules' stages.
type editBody struct {
	plan  *Plan
	in    *counter   // reads src
	mu    sync.Mutex // dec, chain and out: Close may come during a Read
	src   io.ReadCloser
	dec   io.ReadCloser
	chain *chain
	out   bytes.Buffer
	rest  []byte       // of a body in frames, not in the chain yet
	last  error        // what comes behind rest
	given atomic.Int64 // by Read
	err   error
	done  func()
	ended sync.Once
}

func (e *editBody) Read(p []byte) (int, error) {
	n, err := e.read(p)
	e.given.Add(int64(n))
	if err != nil {
		e.end()
	}
	return n, err
}

func (e *editBody) read(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.out.Len() > 0 {
		return e.out.Read(p)
	}
	bp := bufs.Get().(*[]byte)
	defer bufs.Put(bp)
	buf := *bp
	for e.out.Len() == 0 && e.err == nil {
		if len(e.rest) > 0 {
			e.step()
			continue
		}
		n, err := 0, e.last
		if err == nil {
			n, err = e.dec.Read(buf)
		}
		if n > 0 {
			for _, q := range []*Plan{e.plan.tried, e.plan.came} {
				if q != nil {
					q.keep(buf[:n])
				}
			}
			if e.plan.format.Framed() {
				e.rest, e.last = append(e.rest[:0], buf[:n]...), err
				continue
			}
			if werr := e.chain.write(buf[:n]); werr != nil {
				e.fail(werr)
				break
			}
		}
		if err != nil {
			e.plan.whole = err == io.EOF
			// Also if the body was cut: what is held back came, too.
			end := e.chain.close
			if err != io.EOF {
				end = e.chain.end
			}
			if cerr := end(); cerr != nil {
				err = cerr
			}
			e.fail(err)
		}
	}
	if e.out.Len() > 0 {
		return e.out.Read(p)
	}
	return 0, e.err
}

// step has a part of rest go through the chain.
func (e *editBody) step() {
	for len(e.rest) > 0 && e.out.Len() < 16<<10 {
		n := min(len(e.rest), framedStep)
		if err := e.chain.write(e.rest[:n]); err != nil {
			e.fail(err)
			return
		}
		e.rest = e.rest[n:]
	}
}

func (e *editBody) end() {
	e.ended.Do(func() {
		e.mu.Lock()
		e.chain.free()
		e.mu.Unlock()
		e.done()
	})
}

// fail ends the body with err. (e.mu is held.)
func (e *editBody) fail(err error) {
	e.err = err
	if t := e.plan.tried; t != nil && errors.Is(err, ErrBlocked) {
		// If all of it came, what is left to decompress shows too. Otherwise
		// nobody waits for the rest.
		var end error
		if e.in.n == e.plan.Length || e.in.eof {
			e.in.eof = true
			bp := bufs.Get().(*[]byte)
			defer bufs.Put(bp)
			for !t.cut && !(t.kept != nil && t.kept.full()) && end == nil {
				var n int
				n, end = e.dec.Read(*bp)
				t.keep((*bp)[:n])
			}
		}
		e.plan.mu.Lock()
		if t.kept != nil {
			e.plan.kept.Remove()
			e.plan.kept = t.kept
		}
		e.plan.capture, e.plan.cut, e.plan.whole = t.capture, t.cut || end != io.EOF, true
		e.plan.mu.Unlock()
	}
}

// counter counts what is read.
type counter struct {
	r   io.Reader
	n   int64
	eof bool
}

func (c *counter) Read(p []byte) (int, error) {
	if c.eof { // of HTTP/2 the end can come long after the last byte
		return 0, io.EOF
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.eof = c.eof || err == io.EOF
	return n, err
}

func (e *editBody) Close() error {
	err := e.src.Close() // ends a Read that waits
	e.mu.Lock()
	e.dec.Close()
	e.out = bytes.Buffer{}
	if e.err == nil {
		// Who knows the length may close without asking for the end.
		e.plan.whole = !e.plan.Edits && e.given.Load() == e.plan.Length
		e.err = net.ErrClosed
	}
	e.mu.Unlock()
	e.end()
	return err
}

// tapBody passes the original bytes and feeds a copy to the matcher.
type tapBody struct {
	plan     *Plan
	src      io.ReadCloser
	seen     atomic.Int64 // bytes of src that the copy got
	eof      atomic.Bool  // and it got all
	lost     bool         // a Close during a Read came before its bytes
	pw       *io.PipeWriter
	finished chan struct{}
	done     func()
	ended    sync.Once
}

func (t *tapBody) Read(p []byte) (int, error) {
	n, err := t.src.Read(p)
	if n > 0 {
		if _, werr := t.pw.Write(p[:n]); werr == nil {
			t.seen.Add(int64(n))
		} else {
			t.lost = true
		}
	}
	if err != nil {
		t.eof.Store(err == io.EOF && !t.lost)
		t.end()
	}
	return n, err
}

func (t *tapBody) end() {
	t.ended.Do(func() {
		t.pw.Close()
		<-t.finished
		// Who knows the length may close without asking for the end.
		size := t.plan.Length
		if t.plan.room != nil {
			size = t.plan.size
		}
		t.plan.whole = t.plan.read && (t.eof.Load() || t.seen.Load() == size)
		t.done()
	})
}

func (t *tapBody) Close() error {
	err := t.src.Close()
	t.end()
	return err
}
