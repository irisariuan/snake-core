package inspect

import (
	"cmp"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// Side is a request or an answer as it was at one end: as it came, or as it
// was passed on.
type Side struct {
	Method string
	URL    string // the whole address
	Status int    // of an answer
	// Headers are "name: value" lines, the names in lower case.
	Headers []string
	// Body is without its encoding. State says what it is, as
	// Draft.BodyState does.
	Body, State string
	// Protobuf: Body stands for it, as Draft.Body does. It is only to be shown.
	Protobuf bool
	// Data: Body is the bytes of Protobuf, for rules. Shown gives the text.
	Data bool
}

// Header is the value of a header; "": there is none.
func (s *Side) Header(name string) string {
	for _, l := range s.Headers {
		if k, v, _ := strings.Cut(l, ": "); strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// Request is the event's request, as it came from the app or as it was passed
// on. It needs the contents.
func (e *Event) Request(came bool) Side {
	s := Side{Method: e.Method, URL: e.site(false) + cmp.Or(e.Went, e.Path), Headers: e.ReqHeaders, Body: e.ReqBody}
	if b := e.Before; came {
		s.URL = e.site(true) + e.Path
		if b != nil {
			s.Method = cmp.Or(b.Method, s.Method)
			if b.Path != "" {
				s.URL = e.site(true) + b.Path
			}
			if b.ReqHeaders != nil {
				s.Headers = b.ReqHeaders
			}
			if b.ReqBody != nil {
				s.body(b.ReqBody.Text, b.ReqBody.Cut, b.ReqBody.Missing)
				s.Protobuf = b.ReqBody.Protobuf
				return s
			}
		}
	}
	text := e.ReqBody
	if b := e.Before; b != nil && b.ReqBody != nil && b.ReqBody.Protobuf { // to compare it with
		s.Protobuf = true
		text, _ = protoText(e.ReqHeaders, e.ReqData, e.ReqCut)
	}
	s.body(text, e.ReqCut, e.hadBody() && (came || !e.reqNone))
	return s
}

// Answer is the event's answer, likewise. ok: there is one.
func (e *Event) Answer(came bool) (s Side, ok bool) {
	if e.Status == 0 {
		return s, false
	}
	s = Side{Method: e.Method, URL: e.site(true) + e.Path, Status: e.Status, Headers: e.RespHeaders}
	if b := e.Before; came && b != nil {
		s.Status = cmp.Or(b.Status, s.Status)
		if b.RespHeaders != nil {
			s.Headers = b.RespHeaders
		}
		if b.RespBody != nil {
			s.body(b.RespBody.Text, b.RespBody.Cut, b.RespBody.Missing)
			s.Protobuf = b.RespBody.Protobuf
			return s, true
		}
	}
	text := e.RespBody
	if b := e.Before; b != nil && b.RespBody != nil && b.RespBody.Protobuf {
		s.Protobuf = true
		text, _ = protoText(e.RespHeaders, e.RespData, e.RespCut)
	}
	s.body(text, e.RespCut, (came || !e.respNone) && (e.Recv > 0 && !e.WebSocket || len(e.RespData) > 0 || len(e.RespImage) > 0))
	return s, true
}

// Address is where the request went, if that is another site, or else the
// address it was made for.
func (e *Event) Address() string {
	if e.To != "" {
		return e.site(false) + cmp.Or(e.Went, e.Path)
	}
	return e.site(true) + e.Path
}

func (s *Side) body(text string, cut, had bool) {
	s.Body = text
	switch {
	case text == "" && had:
		s.State = BodyMissing
	case cut:
		s.State = BodyCut
		s.Body = wholeLetters(text)
	case !utf8.ValidString(text):
		s.State = BodyOther
	}
}

// Came is an event with its request and answer as they came, with up to most
// bytes of each body, to try rules with.
func (h *Hub) Came(id uint64, most int) (e Event, request, answer Side, answered bool, err error) {
	e, ok := h.Event(id)
	switch {
	case !ok:
		return e, request, answer, false, ErrGone
	case !e.HasContent:
		return e, request, answer, false, errNoContent
	}
	path := e.Path
	if e.Before != nil && e.Before.Path != "" {
		path = e.Before.Path
	}
	if len(path) > pathMax {
		return e, request, answer, false, errLongPath
	}
	request = e.Request(true)
	if answer, answered = e.Answer(true); e.Faked {
		answer, answered = Side{}, false // it is not the site's
	}
	// More of a body than its start is in the store.
	if b := e.Before; e.ReqWhole != nil && (b == nil || b.ReqBody == nil) {
		h.more(id, true, most, &request)
	}
	if b := e.Before; answered && e.RespWhole != nil && (b == nil || b.RespBody == nil) {
		h.more(id, false, most, &answer)
	}
	if b := e.Before; b != nil && b.ReqBody != nil { // that is not what came
		e.ReqData = nil
	}
	if b := e.Before; b != nil && b.RespBody != nil {
		e.RespData = nil
	}
	protoBytes(&request, e.ReqData, e.ReqCut)
	protoBytes(&answer, e.RespData, e.RespCut)
	return e, request, answer, answered, nil
}

// protoBytes gives a side its Protobuf as the bytes that rules get. data is what
// was passed on, if that is what came.
func protoBytes(s *Side, data []byte, cut bool) {
	f := protobuf.FormatOf(s.Header("content-type"))
	switch {
	case f == protobuf.None || !s.Protobuf && len(data) == 0:
		return
	case s.Protobuf: // it was another one
		b, err := f.Bytes(s.Body)
		if s.State != "" || err != nil {
			s.Body, s.State, s.Protobuf = "", BodyMissing, false
			return
		}
		data, cut = b, false
	case len(s.Body) > len(data): // from the store
		data, cut = []byte(s.Body), s.State == BodyCut
	}
	s.Body, s.State, s.Protobuf, s.Data = string(data), "", false, true
	if cut {
		s.State = BodyCut
	}
}

// Shown is a side with Data as it can be shown and compared.
func (s Side) Shown() Side {
	if !s.Data {
		return s
	}
	s.Data = false
	if s.Body == "" {
		return s // nothing was left of it
	}
	text, f := protoText(s.Headers, []byte(s.Body), s.State == BodyCut)
	if s.Body, s.Protobuf = text, true; f == protobuf.None {
		s.State = BodyMissing
	}
	return s
}

func (h *Hub) more(id uint64, sent bool, most int, s *Side) {
	b, ok := h.Body(id, sent)
	if !ok || b.Size <= int64(len(s.Body)) {
		return
	}
	buf := make([]byte, min(b.Size, int64(most)))
	if n, err := b.ReadAt(buf, 0); n < len(buf) || err != nil && err != io.EOF {
		return // it was deleted meanwhile
	}
	s.State = ""
	s.body(string(buf), b.Cut || b.Size > int64(most), true)
}
