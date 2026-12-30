package inspect

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"

	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/protobuf"
)

// Draft is a request as a person edits it: one that is to be sent again
// (Hub.Send), or one that is held (Hub.LetGo).
type Draft struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	// Headers are "name: value" lines, without those that follow from the
	// address and the body, or are between two programs only (notShown).
	Headers []string `json:"headers"`
	Body    string   `json:"body"`
	// BodyState says what Body is, unless it is the whole body.
	BodyState string `json:"body_state,omitempty"`
	// BodyFormat is BodyProtobuf if Body is not what is sent, but a text that
	// stands for it. The hub remembers that itself.
	BodyFormat string `json:"body_format,omitempty"`
	// From is the event it was made from (Hub.Origin).
	From uint64 `json:"from"`
}

// Origin is whose request a Draft was made from, and where it went: sent
// again, it goes the same way. The hub remembers that itself, and does not
// take it from who edits.
type Origin struct {
	App               any
	Client, Host, Dst string
	Scheme            string // Event.Scheme
	To                string // Event.To
	Remote            bool   // another device handled it
	// Way is what the program noted of how it went (Options.Way).
	Way any
}

const originKeep = 32

type origin struct {
	id uint64
	Origin
	proto protobuf.Format // of the body of the draft, if it was shown as a text
}

// from remembers where the draft of an event comes from. h.mu is held.
func (h *Hub) from(ev *Event) {
	f := h.protoIs(ev.ID) // a draft that is open already keeps it
	if w := h.held[ev.ID]; w != nil && w.reply == nil {
		f = w.proto
	}
	h.origins = slices.DeleteFunc(h.origins, func(o origin) bool { return o.id == ev.ID })
	if len(h.origins) >= originKeep {
		h.origins = slices.Delete(h.origins, 0, 1)
	}
	h.origins = append(h.origins, origin{id: ev.ID, proto: f, Origin: Origin{App: ev.App, Client: ev.Client, Scheme: ev.Scheme, Host: ev.Host, Dst: ev.Dst, To: ev.To, Remote: ev.ID&remoteIDs != 0, Way: ev.way}})
}

// Origin tells where d was made from. Drafts of the last requests that were
// opened are known, until Clear.
func (h *Hub) Origin(d Draft) (Origin, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, o := range h.origins {
		if o.id == d.From {
			if u, err := d.Address(); err == nil && u.Scheme == "http" && o.Scheme != "http" {
				return Origin{}, errNoSite // what was sent with TLS is not sent without
			}
			return o.Origin, nil
		}
	}
	return Origin{}, errNoOrigin
}

var errNoOrigin = errors.New("the request this was made from is no longer known: open it again")

// Draft.BodyState.
const (
	BodyCut     = "cut"     // only its start was kept
	BodyMissing = "missing" // there was one, but it was not kept
	BodyOther   = "other"   // it is not UTF-8: some of it is not as it was
	BodyFixed   = "fixed"   // of a held request: it goes as it is and cannot be changed
)

// notShown are the headers a Draft leaves out: they are made anew when the
// request is sent.
func notShown(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"host", "content-length":
		return true
	}
	return false
}

// Draft is the event's request, to be edited and sent again.
func (e *Event) Draft() (Draft, error) {
	if !e.HasContent {
		return Draft{}, errNoContent
	}
	if len(e.Path) > pathMax || e.To != "" && len(e.Went) > pathMax {
		return Draft{}, errLongPath
	}
	d := Draft{Method: e.Method, URL: e.Address(), Headers: []string{}, Body: e.ReqBody, From: e.ID}
	if !strings.HasPrefix(e.Path, "/") { // "*", of OPTIONS
		d.URL = e.site(true) + "/"
	}
	text, f := protoText(e.ReqHeaders, e.ReqData, e.ReqCut)
	switch {
	case f != protobuf.None:
		d.Body, d.BodyFormat = text, BodyProtobuf
	case e.ReqCut && len(e.ReqData) == 0:
		d.BodyState = BodyCut
	case !utf8.ValidString(e.ReqBody):
		d.BodyState = BodyOther
	case e.ReqBody == "" && e.hadBody():
		d.BodyState = BodyMissing
	}
	for _, l := range e.ReqHeaders {
		// The body was kept as text, whatever it was compressed with.
		if name, value, _ := strings.Cut(l, ": "); !notShown(name) && name != "content-encoding" && !(name == "user-agent" && value == "") {
			d.Headers = append(d.Headers, l)
		}
	}
	return d, nil
}

var errLongPath = errors.New("the address of this request is too long to be kept whole")

// scheme is that of the address which the app asked for.
func (e *Event) scheme() string { return cmp.Or(e.Scheme, "https") }

// site is how the address of the request begins, as it came or as it was sent
// on: another site is asked with TLS.
func (e *Event) site(came bool) string {
	if e.To != "" && !came {
		return "https://" + hostText(e.To)
	}
	return e.scheme() + "://" + hostText(e.Host)
}

func hostText(name string) string {
	if ip, err := netip.ParseAddr(name); err == nil && ip.Is6() {
		return "[" + name + "]"
	}
	return name
}

// wholeLetters is the start of a text without the part of a letter at its end.
func wholeLetters(text string) string {
	for i := len(text) - 1; i >= 0 && i >= len(text)-utf8.UTFMax; i-- {
		if utf8.RuneStart(text[i]) {
			if !utf8.FullRuneInString(text[i:]) {
				return text[:i]
			}
			break
		}
	}
	return text
}

// Message is the event's request or answer as an extension gets it, as far as
// it was kept, to try one with. body says what its Body is, as
// Draft.BodyState does.
func (e *Event) Message(answer bool) (m extension.Message, body string, err error) {
	d, err := e.Draft()
	if err != nil {
		return m, "", err
	}
	m = extension.Message{URL: d.URL, Method: e.Method, Headers: map[string][]string{}}
	lines, text, cut, missing := e.ReqHeaders, e.ReqBody, e.ReqCut, e.hadBody()
	if answer {
		if e.Status == 0 || len(e.RespHeaders) == 0 {
			return m, "", errors.New("there is no answer to this request")
		}
		m.Status = e.Status
		lines, text, cut, missing = e.RespHeaders, e.RespBody, e.RespCut, e.Recv > 0 && !e.WebSocket || len(e.RespData) > 0 || len(e.RespImage) > 0
	}
	for _, l := range lines {
		name, value, _ := strings.Cut(l, ": ")
		m.Headers[name] = append(m.Headers[name], value)
	}
	if cut {
		text = wholeLetters(text)
	}
	data := e.ReqData
	if answer {
		data = e.RespData
	}
	if t, f := protoText(lines, data, cut); f != protobuf.None {
		text, m.Format = t, f
	}
	switch {
	case text == "" && missing:
		return m, BodyMissing, nil
	case !utf8.ValidString(text):
		return m, BodyOther, nil
	case cut:
		body = BodyCut
	}
	m.Body = &text
	return m, body, nil
}

// hadBody reports whether the request had a body that is not in ReqBody. A
// blocked one may not have been sent.
func (e *Event) hadBody() bool {
	return e.Sent > 0 && !e.WebSocket || len(e.ReqData) > 0 || len(e.ReqImage) > 0 || slices.ContainsFunc(e.ReqHeaders, func(l string) bool {
		v, ok := strings.CutPrefix(l, "content-length: ")
		return ok && v != "0"
	})
}

// errSend: see Hub.Send.
var errSend = errors.New("the answer could not be read")

var errNoContent = errors.New("the contents of this request were not kept: switch Live Traffic on before the request is made")

// header reads the lines of a Draft.
func (d *Draft) header() (http.Header, error) {
	h, err := headerOf(d.Headers, notShown)
	if err != nil {
		return nil, err
	}
	if _, ok := h["User-Agent"]; !ok {
		h["User-Agent"] = []string{""} // else Go adds its own
	}
	return h, nil
}

// headerOf reads "Name: value" lines; those that are hidden cannot be set.
func headerOf(lines []string, hidden func(name string) bool) (http.Header, error) {
	h := http.Header{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !httpguts.ValidHeaderFieldName(name) {
			return nil, fmt.Errorf("%q is not a header: write Name: value", shorten(l, 60))
		}
		if !httpguts.ValidHeaderFieldValue(value) {
			return nil, fmt.Errorf("the value of the header %s has characters that cannot be sent", name)
		}
		if hidden(name) {
			return nil, fmt.Errorf("the header %s cannot be set: Snake sets it itself", name)
		}
		h.Add(name, value)
	}
	return h, nil
}

// Address is where the draft goes. Its host is as in a TLS hello: small
// letters, other scripts as xn--, and no dot at the end.
func (d *Draft) Address() (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(d.URL))
	if err != nil {
		return nil, errors.New("the address cannot be read")
	}
	if u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" {
		return nil, errNoSite
	}
	if u.User != nil {
		return nil, errors.New("a name and password do not go in the address: use an Authorization header")
	}
	host, err := hostOf(u.Hostname())
	if err != nil {
		return nil, err
	}
	if host != u.Hostname() {
		if p := u.Port(); p != "" {
			host += ":" + p
		}
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

var (
	errNoSite   = errors.New("the address has to begin with https:// and name a site")
	errSiteName = errors.New("the name of the site cannot be read")
)

func hostOf(name string) (string, error) {
	if _, err := netip.ParseAddr(name); err == nil {
		return name, nil
	}
	if strings.IndexFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		var err error
		if name, err = idna.Lookup.ToASCII(name); err != nil {
			return "", errSiteName
		}
	}
	if name = strings.TrimSuffix(strings.ToLower(name), "."); name == "" {
		return "", errNoSite
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return "", errSiteName
	}
	return name, nil
}

func (d *Draft) method() (string, error) {
	m := strings.TrimSpace(d.Method)
	if !httpguts.ValidHeaderFieldName(m) || strings.EqualFold(m, http.MethodConnect) { // both are tokens
		return "", fmt.Errorf("%q is not a method, such as GET or POST", shorten(m, 60))
	}
	return m, nil
}

// request is what the draft says to send. f is what its body stands for
// (protobuf.None: for itself).
func (d *Draft) request(ctx context.Context, f protobuf.Format) (*http.Request, error) {
	m, err := d.method()
	if err != nil {
		return nil, err
	}
	u, err := d.Address()
	if err != nil {
		return nil, err
	}
	h, err := d.header()
	if err != nil {
		return nil, err
	}
	r := (&http.Request{Method: m, URL: u, Host: u.Host, Header: h, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}).WithContext(ctx)
	body, err := bodyOf(d.Body, f)
	if err != nil {
		return nil, err
	}
	setBody(r, body)
	return r, nil
}

func setBody(r *http.Request, body []byte) {
	r.Header.Del("Content-Length")
	r.TransferEncoding = nil
	r.GetBody = nil
	r.ContentLength = int64(len(body))
	r.Body = http.NoBody
	if len(body) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
}
