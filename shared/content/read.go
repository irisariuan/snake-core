package content

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// textWait is how long a body whose text is to be read as a whole may
	// take: it can also go on for ever.
	textWait = 5 * time.Second
	// textStart is what is read of it before there has to be room for all it
	// can be: most bodies are no longer.
	textStart = 16 << 10
)

// Space is where bodies that are held share a limit.
type Space interface {
	// Take waits for n bytes, no longer than ctx.
	Take(ctx context.Context, n int) error
	Give(n int)
}

// Texts reads whole bodies as text.
type Texts struct {
	Most  int // the longest one, in bytes, as it is sent and unpacked
	Space Space
	More  Decoder // as for NewPlan
}

// Read reads a body with these headers as one text, decompressed. ok is
// false if it is no text, too long, came apart, or takes too long; nothing is
// waited for if the headers say so already. rest is to stand for the body from
// now on, and has all of it. length is its length as it is sent (-1: not
// known).
//
// err: it may be a text, but there was no Space for it in time. With ok, the
// caller gives held bytes back when it needs neither text nor rest any more.
//
// upload: the body is of a request. One of no known length is not read, as it
// may wait for the answer.
func (t Texts) Read(ctx context.Context, body io.ReadCloser, h http.Header, length int64, upload bool) (text string, ok bool, rest io.ReadCloser, held int, err error) {
	mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	if !TextLike(mt) || strings.EqualFold(strings.TrimSpace(mt), "text/event-stream") || h.Get("Content-Range") != "" ||
		length > int64(t.Most) || upload && length < 0 {
		return "", false, body, 0, nil
	}
	enc := h.Get("Content-Encoding")
	if _, known := decoder(enc, nil, t.More); !known {
		return "", false, body, 0, nil
	}
	end := time.Now().Add(textWait)
	in, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	// need has the body hold n bytes of the space.
	need := func(n int) error {
		if n > held {
			if err := t.Space.Take(in, n-held); err != nil {
				return err
			}
		} else if n < held {
			t.Space.Give(held - n)
		}
		held = n
		return nil
	}
	no := func(rest io.ReadCloser, err error) (string, bool, io.ReadCloser, int, error) {
		_ = need(0)
		return "", false, rest, 0, err
	}
	start := min(textStart, t.Most+1)
	if err := need(start); err != nil {
		return no(body, err)
	}
	a := readAhead(ctx, body)
	b, err := a.peek(start, time.Until(end))
	if err == nil && len(b) >= start {
		if err := need(t.Most + 1); err != nil {
			return no(a, err)
		}
		b, err = a.peek(t.Most+1, time.Until(end))
	}
	if err != io.EOF || len(b) > t.Most {
		return no(a, nil)
	}
	rest = io.NopCloser(bytes.NewReader(b))
	if enc == "" {
		if !utf8.Valid(b) {
			return no(rest, nil)
		}
		text = string(b)
	} else {
		if err := need(t.Most + 1); err != nil {
			return no(rest, err)
		}
		dec, _ := decoder(enc, bytes.NewReader(b), t.More)
		defer dec.Close()
		out, err := io.ReadAll(io.LimitReader(dec, int64(t.Most)+1))
		if err != nil || len(out) > t.Most || !utf8.Valid(out) {
			return no(rest, nil)
		}
		text = string(out)
	}
	_ = need(min(max(len(b), len(text)), held))
	return text, true, rest, held, nil
}

// SetText puts a text in the place of a body: it changes the headers that no
// longer hold. answer: they are those of an answer.
func SetText(h http.Header, text string, answer bool) io.ReadCloser {
	if answer {
		edited(h, true)
	} else {
		for _, k := range []string{"Content-Encoding", "Content-MD5", "Digest"} {
			h.Del(k)
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(text)))
	mt, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if set := params["charset"]; err == nil && set != "" && !strings.EqualFold(set, "utf-8") && strings.ContainsFunc(text, func(r rune) bool { return r >= utf8.RuneSelf }) {
		params["charset"] = "utf-8" // all of it could be read as such before
		h.Set("Content-Type", mime.FormatMediaType(mt, params))
	}
	return io.NopCloser(strings.NewReader(text))
}
