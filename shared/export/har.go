package export

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// HAR 1.2: https://github.com/ahmadnassri/har-spec/blob/master/versions/1.2.md
type (
	har struct {
		Log harLog `json:"log"`
	}
	harLog struct {
		Version string     `json:"version"`
		Creator harCreator `json:"creator"`
		Entries []harEntry `json:"entries"`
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

// HAR writes requests down as a HAR file, the oldest first. Unless logins is
// set, cookies and headers and parts of addresses that by their names hold a
// login are left out. Passwords in bodies stay either way.
func HAR(events []inspect.Event, version string, logins bool) ([]byte, error) {
	l := harLog{Version: "1.2", Creator: harCreator{"Snake", version}, Entries: []harEntry{}}
	if !logins {
		l.Comment = "Cookies and login headers were left out."
	}
	for i := range events {
		l.Entries = append(l.Entries, entry(&events[i], !logins))
	}
	return json.Marshal(har{l})
}

const (
	cutNote  = "Only the start was kept."
	noneNote = "The contents were not kept."
)

func entry(e *inspect.Event, clean bool) harEntry {
	version := "HTTP/1.1"
	if e.Proto == "h2" {
		version = "HTTP/2"
	}
	address := "https://" + e.Host + e.Path
	if clean {
		address = cleanURL(address)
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

	h, kind := headers(e.ReqHeaders, clean)
	out.Request = harRequest{Method: e.Method, URL: address, HTTPVersion: version, Headers: h, QueryString: query(address),
		Cookies: cookies(e.ReqHeaders, clean, false), HeadersSize: -1, BodySize: e.Sent}
	switch {
	case e.ReqBody != "":
		out.Request.PostData = &harPost{MimeType: kind, Params: []harPair{}, Text: e.ReqBody}
		if e.ReqCut {
			out.Request.PostData.Comment = cutNote
		}
	case len(e.ReqImage) > 0:
		out.Request.PostData = &harPost{MimeType: kind, Params: []harPair{}, Comment: noneNote}
	}
	h, kind = headers(e.RespHeaders, clean)
	out.Response = harResponse{Status: e.Status, StatusText: http.StatusText(e.Status), HTTPVersion: version, Headers: h,
		Cookies: cookies(e.RespHeaders, clean, true), HeadersSize: -1, BodySize: e.Recv,
		Content: harContent{Size: e.Recv, MimeType: kind, Text: e.RespBody}}
	for _, p := range h {
		if p.Name == "location" {
			out.Response.RedirectURL = p.Value
		}
	}
	c := &out.Response.Content
	switch {
	case len(e.RespImage) > 0:
		c.Text, c.Encoding, c.Size = base64.StdEncoding.EncodeToString(e.RespImage), "base64", int64(len(e.RespImage))
	case e.RespCut:
		c.Comment = cutNote
	case e.RespBody != "":
		c.Size = int64(len(e.RespBody)) // as it is here, not compressed
	case e.Recv > 0:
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
		case name == "content-type":
			contentType = value
		case !clean:
		case name == "cookie", name == "set-cookie", login(name):
			value = Removed
		case name == "location", name == "referer", name == "content-location":
			value = cleanURL(value)
		}
		out = append(out, harPair{name, value})
	}
	return out, contentType
}

// login reports whether something of this name lets people in, or is likely
// to.
func login(name string) bool {
	name = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	if strings.HasPrefix(name, "accesscontrol") {
		return false
	}
	switch name {
	case "sid", "sig", "code", "state", "pass", "pwd", "jwt", "key", "otp", "pin":
		return true
	}
	for _, s := range []string{"auth", "token", "secret", "apikey", "password", "passwd", "session", "credential", "csrf", "xsrf", "signature", "accesskey"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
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

// params takes an address apart: before its query, the name=value parts, also
// where they do not parse, and what follows "#".
func params(address string) (front string, list []string, back string) {
	front, back, _ = strings.Cut(address, "#")
	front, q, ok := strings.Cut(front, "?")
	if ok {
		list = strings.Split(q, "&")
	}
	return front, list, back
}

func text(s string) string {
	if t, err := url.QueryUnescape(s); err == nil {
		return t
	}
	return s
}

func query(address string) []harPair {
	out := []harPair{}
	_, list, _ := params(address)
	for _, p := range list {
		if name, value, _ := strings.Cut(p, "="); p != "" {
			out = append(out, harPair{text(name), text(value)})
		}
	}
	return out
}

func cleanURL(address string) string {
	front, list, back := params(address)
	clean := func(list []string) string {
		for i, p := range list {
			if name, value, ok := strings.Cut(p, "="); ok && value != "" && login(text(name)) {
				list[i] = name + "=" + url.QueryEscape(Removed)
			}
		}
		return strings.Join(list, "&")
	}
	if u, err := url.Parse(front); err == nil && u.User != nil {
		u.User = nil
		front = u.String()
	}
	if list != nil {
		front += "?" + clean(list)
	}
	if back != "" { // logins hand tokens over there too
		front += "#" + clean(strings.Split(back, "&"))
	}
	return front
}
