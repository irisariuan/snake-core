package export

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// HAR 1.2: https://github.com/ahmadnassri/har-spec/blob/master/versions/1.2.md
type (
	harLog struct {
		Version string     `json:"version"`
		Creator harCreator `json:"creator"`
		Comment string     `json:"comment,omitempty"`
	}
	harCreator struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	harEntry struct {
		Started    string      `json:"startedDateTime"`
		Time       int64       `json:"time"`
		Request    harRequest  `json:"request"`
		Response   harResponse `json:"response"`
		Cache      struct{}    `json:"cache"`
		Timings    harTimings  `json:"timings"`
		Connection string      `json:"connection,omitempty"`
		Comment    string      `json:"comment,omitempty"`
	}
	harTimings struct {
		Send    int64 `json:"send"`
		Wait    int64 `json:"wait"`
		Receive int64 `json:"receive"`
	}
	harPair struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	harRequest struct {
		Method      string    `json:"method"`
		URL         string    `json:"url"`
		HTTPVersion string    `json:"httpVersion"`
		Cookies     []harPair `json:"cookies"`
		Headers     []harPair `json:"headers"`
		QueryString []harPair `json:"queryString"`
		PostData    *harPost  `json:"postData,omitempty"`
		HeadersSize int       `json:"headersSize"`
		BodySize    int64     `json:"bodySize"`
	}
	harPost struct {
		MimeType string    `json:"mimeType"`
		Params   []harPair `json:"params"`
		Text     string    `json:"text"`
		Comment  string    `json:"comment,omitempty"`
	}
	harResponse struct {
		Status      int        `json:"status"`
		StatusText  string     `json:"statusText"`
		HTTPVersion string     `json:"httpVersion"`
		Cookies     []harPair  `json:"cookies"`
		Headers     []harPair  `json:"headers"`
		Content     harContent `json:"content"`
		RedirectURL string     `json:"redirectURL"`
		HeadersSize int        `json:"headersSize"`
		BodySize    int64      `json:"bodySize"`
	}
	harContent struct {
		Size     int64  `json:"size"`
		MimeType string `json:"mimeType"`
		Text     string `json:"text,omitempty"`
		Encoding string `json:"encoding,omitempty"`
		Comment  string `json:"comment,omitempty"`
	}
)

// Removed stands in a HAR file for what was left out of it.
const Removed = "(removed by Snake)"

// HAR writes requests down as a HAR file, in the order they come in. Unless logins is
// set, cookies and headers and parts of addresses that by their names hold a
// login are left out. Bodies stay as they are either way.
func HAR(w io.Writer, events iter.Seq[*inspect.Event], version string, logins bool) error {
	head := harLog{Version: "1.2", Creator: harCreator{"Snake", version}}
	if !logins {
		head.Comment = "Cookies and login headers were left out, and what looks like a login in addresses. Bodies are as they were."
	}
	b, err := json.Marshal(head)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(w, `{"log":%s,"entries":[`, b[:len(b)-1]); err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // "<" as six bytes
	first := true
	for e := range events {
		if !first {
			if _, err = io.WriteString(w, ","); err != nil {
				return err
			}
		}
		first = false
		if err = enc.Encode(entry(e, !logins)); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]}}\n")
	return err
}

const (
	cutNote  = "Only the start was kept."
	dataNote = "The contents are not text and are left out."
	noneNote = "The contents were not kept."
)

func entry(e *inspect.Event, clean bool) harEntry {
	version := "HTTP/1.1"
	if e.Proto == "h2" {
		version = "HTTP/2"
	}
	address := "https://" + e.Host + e.Path
	if clean {
		address = scrub(address, 0, inAddress)
	}
	out := harEntry{Started: e.Time.Format("2006-01-02T15:04:05.000Z07:00"), Time: e.Millis, Timings: harTimings{Wait: e.Millis}}
	if e.Conn != 0 {
		out.Connection = strconv.FormatUint(e.Conn, 10)
	}
	var notes []string
	if !e.HasContent {
		notes = append(notes, noneNote)
	}
	switch {
	case e.Blocked != "":
		notes = append(notes, "Blocked by Snake.")
	case e.Error != "":
		notes = append(notes, e.Error)
	case !e.Done:
		notes = append(notes, "Not finished yet.")
	}
	out.Comment = strings.Join(notes, " ")

	sent, recv := e.Sent, e.Recv
	if e.WebSocket { // that of its messages
		sent, recv = 0, 0
	}
	h, kind := headers(e.ReqHeaders, clean)
	out.Request = harRequest{Method: e.Method, URL: address, HTTPVersion: version, Headers: h, QueryString: query(address),
		Cookies: cookies(e.ReqHeaders, clean, false), HeadersSize: -1, BodySize: sent}
	switch {
	case e.ReqBody != "":
		out.Request.PostData = &harPost{MimeType: kind, Params: []harPair{}, Text: e.ReqBody}
		if e.ReqCut {
			out.Request.PostData.Comment = cutNote
		}
	case len(e.ReqData) > 0:
		out.Request.PostData = &harPost{MimeType: kind, Params: []harPair{}, Comment: dataNote}
	case len(e.ReqImage) > 0 || e.ReqWhole != nil:
		out.Request.PostData = &harPost{MimeType: kind, Params: []harPair{}, Comment: noneNote}
	}
	h, kind = headers(e.RespHeaders, clean)
	out.Response = harResponse{Status: e.Status, StatusText: http.StatusText(e.Status), HTTPVersion: version, Headers: h,
		Cookies: cookies(e.RespHeaders, clean, true), HeadersSize: -1, BodySize: recv,
		Content: harContent{Size: recv, MimeType: kind, Text: e.RespBody}}
	for _, p := range h {
		if p.Name == "location" {
			out.Response.RedirectURL = p.Value
		}
	}
	c := &out.Response.Content
	switch {
	case len(e.RespImage) > 0:
		c.Text, c.Encoding, c.Size = base64.StdEncoding.EncodeToString(e.RespImage), "base64", int64(len(e.RespImage))
	case len(e.RespData) > 0:
		c.Text, c.Encoding = base64.StdEncoding.EncodeToString(e.RespData), "base64"
		if e.RespCut {
			c.Comment = cutNote
		} else {
			c.Size = int64(len(e.RespData))
		}
	case e.RespCut:
		c.Comment = cutNote
	case e.RespBody != "":
		c.Size = int64(len(e.RespBody)) // as it is here, not compressed
	case recv > 0:
		c.Comment = noneNote
	}
	return out
}

func headers(lines []string, clean bool) (out []harPair, contentType string) {
	out = []harPair{}
	for _, l := range lines {
		name, value, _ := strings.Cut(l, ":")
		value = strings.TrimSpace(value)
		switch {
		case !clean:
		case login(name) || token.MatchString(value):
			value = Removed
		case name == "location", name == "referer", name == "content-location":
			value = scrub(value, 0, inAddress)
		default:
			value = scrub(addresses.ReplaceAllStringFunc(value, func(a string) string { return scrub(a, 0, inAddress) }), 0, inText)
		}
		if name == "content-type" {
			contentType = value
		}
		out = append(out, harPair{name, value})
	}
	return out, contentType
}

// login reports whether something of this name lets people in, or is likely
// to. Too many are better than too few.
func login(name string) bool {
	name = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	if strings.HasPrefix(name, "accesscontrol") {
		return false
	}
	switch name {
	case "sid", "sig", "state", "pass", "pwd", "otp", "pin", "nonce":
		return true
	}
	for _, s := range []string{"key", "code", "sessid", "sessionid"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	for _, s := range []string{"auth", "token", "secret", "apikey", "password", "passwd", "passcode", "session", "credential", "csrf", "xsrf", "signature",
		"accesskey", "cookie", "jwt", "assertion", "saml", "ticket", "refresh"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

var (
	// token is a value that is a login whatever its name.
	token = regexp.MustCompile(`(?i)^(bearer|basic|digest|negotiate) |\beyJ[\w-]+\.[\w-]+\.`)
	// name=value, wherever it stands: in a query, a path or what follows "#",
	// and in a header, where other things may follow it.
	inAddress = regexp.MustCompile(`([^\s=&;#?/"'<>,]+)=([^\s&#"<>]*)`)
	inText    = regexp.MustCompile(`([^\s=&;#?/"'<>,]+)=("(?:[^"\\]|\\.)*"|[^\s&;#"'<>,]*)`)
	addresses = regexp.MustCompile(`https?://[^\s<>"]+|<[^<>]*>`)
	inJSON    = regexp.MustCompile(`"([^"\\]+)"\s*:\s*("(?:[^"\\]|\\.)*"|[\[{].*|[^\s",{}\[\]]+)`)
	userinfo  = regexp.MustCompile(`//[^/?#@\s]+@`)
)

// scrub takes logins out of an address, or of a text that holds some, also
// out of addresses that are values in it.
func scrub(s string, depth int, pair *regexp.Regexp) string {
	s = userinfo.ReplaceAllString(s, "//")
	s = inJSON.ReplaceAllStringFunc(s, func(p string) string {
		if m := inJSON.FindStringSubmatch(p); login(m[1]) {
			return `"` + m[1] + `":"` + Removed + `"`
		}
		return p
	})
	return pair.ReplaceAllStringFunc(s, func(p string) string {
		name, value, _ := strings.Cut(p, "=")
		if value == "" {
			return p
		}
		if login(text(name)) || token.MatchString(text(value)) {
			return name + "=" + url.QueryEscape(Removed)
		}
		return name + "=" + scrubValue(value, depth+1)
	})
}

// scrubValue is scrub for a value that may be written as in an address, more
// than once.
func scrubValue(v string, depth int) string {
	inner := text(v)
	switch {
	case depth > 5 && strings.ContainsAny(v, "=%"):
		return url.QueryEscape(Removed)
	case inner == v:
		return scrub(v, depth, inAddress)
	}
	if c := scrubValue(inner, depth+1); c != inner {
		return url.QueryEscape(c)
	}
	return v
}

func cookies(lines []string, clean, set bool) []harPair {
	out := []harPair{}
	if clean {
		return out
	}
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "set-cookie:"); ok && set {
			v, _, _ = strings.Cut(v, ";")
			name, value, _ := strings.Cut(v, "=")
			out = append(out, harPair{strings.TrimSpace(name), strings.TrimSpace(value)})
		} else if v, ok := strings.CutPrefix(l, "cookie:"); ok && !set {
			for _, c := range strings.Split(v, ";") {
				if name, value, _ := strings.Cut(c, "="); strings.TrimSpace(name) != "" {
					out = append(out, harPair{strings.TrimSpace(name), strings.TrimSpace(value)})
				}
			}
		}
	}
	return out
}

func text(s string) string {
	if t, err := url.QueryUnescape(s); err == nil {
		return t
	}
	return s
}

func query(address string) []harPair {
	out := []harPair{}
	address, _, _ = strings.Cut(address, "#")
	_, q, _ := strings.Cut(address, "?")
	for _, p := range strings.Split(q, "&") {
		if name, value, _ := strings.Cut(p, "="); p != "" {
			out = append(out, harPair{text(name), text(value)})
		}
	}
	return out
}
