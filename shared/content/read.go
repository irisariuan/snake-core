package content

import (
	"bytes"
	"context"
	"errors"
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
	// take: it can also go on for ever. As long again it waits for Space.
	textWait = 5 * time.Second
	// textStart is what is read of it without Space: most bodies are no
	// longer.
	textStart = 16 << 10
)

// Space is where bodies that are held share a limit.
type Space interface {
	// Take waits for n bytes, no longer than ctx.
	Take(ctx context.Context, n int) error
	Give(n int)
}

var (
	// ErrSpace: there was no Space for a body in time.
	ErrSpace = errors.New("too many messages are looked at at once")
	// ErrLate: a request's body did not come in time.
	ErrLate = errors.New("the body of the request did not come in time")
)

// Texts reads whole bodies as text.
type Texts struct {
	Most  int // the longest one, in bytes, as it is sent and unpacked
	Space Space
	More  Decoder // as for NewPlan
	// Data: the body is to be read whatever it is, and not only as a text.
	Data bool
	// Soon: an answer is given only a moment to end, as it can go on for long.
	Soon bool
	// Make, with Data, is what makes the text of the body, no longer than Most.
	// Its room is taken together with that of the body.
	Make func(b []byte) (string, bool)
}

// Read reads a body with these headers as one text, decompressed. ok is
// false if it is no text, too long, came apart, or takes too long; nothing is
// waited for if the headers say so already. rest is to stand for the body from
// now on, and has all of it. length is its length as it is sent (-1: not
// known).
//
// err: it may be a text, but there was no Space for it (ErrSpace), or it was
// late although its length is known (ErrLate): then the app waits, or others
// of its uploads leave no room for this one on their connection. held is what
// it has of Space, also without ok: the caller gives that back when the
// beginning of rest (or what is sent in its place) has been read.
//
// upload: the body is of a request. One of no known length is not read, as it
// may wait for the answer; with Data it is given a moment to end.
func (t Texts) Read(ctx context.Context, body io.ReadCloser, h http.Header, length int64, upload bool) (text string, ok bool, rest io.ReadCloser, held int, err error) {
	mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	open := upload && length < 0
	if !t.Data && (!TextLike(mt) || endless(mt) || open) || h.Get("Content-Range") != "" || length > int64(t.Most) {
		return "", false, body, 0, nil
	}
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	if _, known := decoder(enc, nil, t.More); !known {
		return "", false, body, 0, nil
	}
	plain := enc == "" || enc == "identity"
	// It is taken once and all at once: who waits for more while holding some
	// can wait for others that do the same.
	take := func(n int) error {
		if t.Make != nil {
			n += min(madeMost*n, t.Most)
		}
		in, cancel := context.WithTimeout(ctx, textWait)
		defer cancel()
		if t.Space.Take(in, n) != nil {
			return ErrSpace
		}
		held = n
		return nil
	}
	// keep has it hold no more than n.
	keep := func(n int) {
		if n < held {
			t.Space.Give(held - n)
			held = n
		}
	}
	made := func(sent, b []byte) (string, bool, io.ReadCloser, int, error) {
		text, ok := "", true
		if t.Make == nil {
			text = string(b)
		} else if text, ok = t.Make(b); ok {
			keep(len(sent) + len(text))
			return text, true, rest, held, nil
		}
		if keep(max(len(sent), len(b))); !ok {
			keep(len(sent))
		}
		return text, ok, rest, held, nil
	}
	a := readAhead(ctx, body)
	most := textWait
	if open || t.Soon && !upload {
		most = peekWait
	}
	end := time.Now().Add(most)
	b, err := a.peek(min(textStart, t.Most+1), most)
	if err == nil && time.Now().Before(end) {
		n := t.Most + 1
		if plain && length >= 0 {
			n = int(length) + 1
		}
		if n > len(b) {
			left := time.Until(end)
			if err := take(n); err != nil {
				return "", false, a, 0, err
			}
			b, err = a.peek(n, left)
		}
	}
	if err != io.EOF || len(b) > t.Most {
		keep(len(b))
		if upload && !open && err == nil && len(b) <= t.Most {
			return "", false, a, held, ErrLate
		}
		return "", false, a, held, nil
	}
	rest = io.NopCloser(bytes.NewReader(b))
	if plain {
		keep(len(b))
		if !t.Data && !utf8.Valid(b) {
			return "", false, rest, held, nil
		}
		return made(b, b)
	}
	if held == 0 {
		if err := take(t.Most + 1); err != nil {
			return "", false, rest, 0, err
		}
	}
	dec, _ := decoder(enc, bytes.NewReader(b), t.More)
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, int64(t.Most)+1))
	if err != nil || len(out) > t.Most || !t.Data && !utf8.Valid(out) {
		keep(len(b))
		return "", false, rest, held, nil
	}
	return made(b, out)
}

// madeMost is how long what Make gives is thought to be, for each byte.
const madeMost = 4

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

// endless reports whether a body of a media type is not waited for, as it
// rarely ends soon.
func endless(mt string) bool {
	mt = strings.ToLower(strings.TrimSpace(mt))
	return mt == "text/event-stream" || lines(mt)
}
