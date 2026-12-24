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

// textWait is how long a body whose text is to be read as a whole may take: it
// can also go on for ever.
const textWait = 5 * time.Second

// ReadText reads a body with these headers as one text, decompressed. ok is
// false if it is no text, is longer than most, came apart, or takes too long;
// nothing is waited for if the headers say so already. rest is to stand for
// the body from now on, and has all of it. length is its length as it is sent
// (-1: not known), more as for NewPlan.
//
// upload: the body is of a request. One of no known length is not read, as it
// may wait for the answer.
func ReadText(ctx context.Context, body io.ReadCloser, h http.Header, length int64, most int, upload bool, more Decoder) (text string, ok bool, rest io.ReadCloser) {
	mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	if !TextLike(mt) || strings.EqualFold(strings.TrimSpace(mt), "text/event-stream") || h.Get("Content-Range") != "" ||
		length > int64(most) || upload && length < 0 {
		return "", false, body
	}
	enc := h.Get("Content-Encoding")
	if _, known := decoder(enc, nil, more); !known {
		return "", false, body
	}
	a := readAhead(ctx, body)
	wait := textWait
	if upload {
		wait = time.Hour // it ends with ctx
	}
	b, err := a.peek(most+1, wait)
	if err != io.EOF || len(b) > most {
		return "", false, a
	}
	rest = io.NopCloser(bytes.NewReader(b))
	dec, _ := decoder(enc, bytes.NewReader(b), more)
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, int64(most)+1))
	if err != nil || len(out) > most || !utf8.Valid(out) {
		return "", false, rest
	}
	return string(out), true, rest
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
