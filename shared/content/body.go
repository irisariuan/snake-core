package content

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
)

// textLike reports whether a Content-Type is text a rule can sensibly
// match: text, JSON, XML, scripts and forms. Media and archives are not.
func textLike(contentType string) bool {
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
	switch mt {
	case "application/json", "application/xml", "application/javascript", "application/x-javascript",
		"application/ecmascript", "application/x-www-form-urlencoded", "application/graphql",
		"application/x-ndjson", "application/manifest+json", "image/svg+xml":
		return true
	}
	return false
}

// Decoder decompresses one more encoding (in lower case), besides gzip and
// deflate; nil: not one it knows. It must not read from r before the first
// Read (see Lazy): it is also asked with r nil.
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
		return Lazy(func() (io.ReadCloser, error) { return gzip.NewReader(r) }), true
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
	if more != nil {
		if rc := more(encoding, r); rc != nil {
			return rc, true
		}
	}
	return nil, false
}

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

// captureLimit is how much of a body a Plan keeps for the viewer.
const captureLimit = 64 << 10

var bufs = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// Plan is what to do with one body.
type Plan struct {
	// Edits: the body is sent on decompressed, and rewritten if Replaces.
	// The caller drops the headers that no longer hold (Content-Encoding,
	// Content-Length and so on).
	Edits    bool
	Replaces bool // a rule replaces
	// through: the body goes through the rules on its way, because one
	// replaces or blocks. Otherwise they get a copy.
	through bool
	rules   []*Rule
	more    Decoder
	capture *bytes.Buffer
	hit     func(*Rule)
}

// NewPlan decides how a body with these headers is handled by the picked
// rules; nil: it passes untouched. capture keeps its start, for the viewer.
// hit is called once per match, also from another goroutine. more knows
// further encodings, and may be nil.
func NewPlan(rules []*Rule, h http.Header, capture bool, more Decoder, hit func(*Rule)) *Plan {
	if (len(rules) == 0 && !capture) || !textLike(h.Get("Content-Type")) {
		return nil
	}
	if _, ok := decoder(h.Get("Content-Encoding"), nil, more); !ok {
		return nil
	}
	p := &Plan{rules: rules, more: more, hit: hit}
	for _, r := range rules {
		p.Replaces = p.Replaces || r.Action == Replace
		p.through = p.through || r.Action == Replace || r.Action == Block
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))) {
	case "", "identity":
		p.Edits = p.Replaces
	default: // which of the compressed bytes hold a match is not known
		p.Edits = p.through
	}
	if capture {
		p.capture = &bytes.Buffer{}
	}
	return p
}

// Captured is the start of the body, once it has ended (Wrap's done).
func (p *Plan) Captured() (_ string, ok bool) {
	if p.capture == nil {
		return "", false
	}
	return p.capture.String(), true
}

func (p *Plan) keep(b []byte) {
	if p.capture != nil && p.capture.Len() < captureLimit {
		p.capture.Write(b[:min(len(b), captureLimit-p.capture.Len())])
	}
}

// WeakETag marks the ETag of an answer that is sent on decompressed but
// otherwise unchanged: it stands for the same content, not the same bytes.
func WeakETag(h http.Header) {
	if t := h.Get("ETag"); t != "" && !strings.HasPrefix(t, "W/") {
		h.Set("ETag", "W/"+t)
	}
}

// Wrap returns the body to send on in place of body, which came with this
// Content-Encoding. If a rule replaces or blocks, only what the rules let
// through is read from it, and a Read fails with ErrBlocked where one blocks
// it; otherwise the original bytes are, matched on their way. done is called
// once, at its end.
func (p *Plan) Wrap(body io.ReadCloser, encoding string, done func()) io.ReadCloser {
	if p.through {
		dec, _ := decoder(encoding, body, p.more)
		e := &editBody{src: body, dec: dec, done: done}
		e.chain = newChain(p.rules, p.hit, func(b []byte) error {
			p.keep(b)
			e.out.Write(b)
			return nil
		})
		return e
	}
	pr, pw := io.Pipe()
	t := &tapBody{src: body, pw: pw, finished: make(chan struct{}), done: done}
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
				if total += n; total >= ScanLimit && err == nil {
					// Enough matched: the rest is not even decompressed.
					_ = ch.close()
					_, _ = io.Copy(io.Discard, pr)
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					_ = ch.close()
				}
				// The rest is passed without being matched.
				_, _ = io.Copy(io.Discard, pr)
				return
			}
		}
	}()
	return t
}

// editBody reads the decompressed body through the rules' stages.
type editBody struct {
	mu    sync.Mutex // dec, chain and out: Close may come during a Read
	src   io.ReadCloser
	dec   io.ReadCloser
	chain *chain
	out   bytes.Buffer
	err   error
	done  func()
	ended sync.Once
}

func (e *editBody) Read(p []byte) (int, error) {
	n, err := e.read(p)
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
		n, err := e.dec.Read(buf)
		if n > 0 {
			if werr := e.chain.write(buf[:n]); werr != nil {
				e.err = werr
				break
			}
		}
		if err != nil {
			if err == io.EOF {
				if cerr := e.chain.close(); cerr != nil {
					err = cerr
				}
			}
			e.err = err
		}
	}
	if e.out.Len() > 0 {
		return e.out.Read(p)
	}
	return 0, e.err
}

func (e *editBody) end() { e.ended.Do(e.done) }

func (e *editBody) Close() error {
	err := e.src.Close() // ends a Read that waits
	e.mu.Lock()
	e.dec.Close()
	if e.err == nil {
		e.err = net.ErrClosed
	}
	e.mu.Unlock()
	e.end()
	return err
}

// tapBody passes the original bytes and feeds a copy to the matcher.
type tapBody struct {
	src      io.ReadCloser
	pw       *io.PipeWriter
	finished chan struct{}
	done     func()
	ended    sync.Once
}

func (t *tapBody) Read(p []byte) (int, error) {
	n, err := t.src.Read(p)
	if n > 0 {
		_, _ = t.pw.Write(p[:n])
	}
	if err != nil {
		t.end()
	}
	return n, err
}

func (t *tapBody) end() {
	t.ended.Do(func() {
		t.pw.Close()
		<-t.finished
		t.done()
	})
}

func (t *tapBody) Close() error {
	err := t.src.Close()
	t.end()
	return err
}
