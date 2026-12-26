// Package parsed turns what the live viewer kept of a request and its answer
// (package shared/inspect) into something an app can draw as it is: texts cut
// into coloured pieces, forms and headers as names with values, pictures as
// their bytes. All of it comes from outside, so nothing here runs or loads
// anything, what does not show is written out, and the sizes are bounded.
package parsed

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// The kinds of a Body.
const (
	Text  = "text"  // Blocks
	Form  = "form"  // Fields
	Image = "image" // Data
	// LeftOut: there was a body, of which nothing was kept, or that cannot
	// be shown (Event.ReqWhole, RespWhole).
	LeftOut = "left_out"
)

// Exchange is a request and its answer.
type Exchange struct {
	Query       []Field  `json:"query,omitempty"` // of the address
	ReqHeaders  []Header `json:"req_headers,omitempty"`
	RespHeaders []Header `json:"resp_headers,omitempty"`
	ReqBody     *Body    `json:"req_body,omitempty"`
	RespBody    *Body    `json:"resp_body,omitempty"`
	// Changes is what rules, extensions and the person changed on its way.
	Changes []Change `json:"changes,omitempty"`
}

// Field is a name with its value.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// Header is one header line. Parts are what its value consists of, for those
// that are lists of names and values (cookies).
type Header struct {
	Field
	Parts []Field `json:"parts,omitempty"`
}

// Body is what was sent or answered.
type Body struct {
	Kind string `json:"kind"`
	// Format is its name ("JSON", "PNG"), "" for plain text.
	Format string `json:"format,omitempty"`
	// Blocks are the text in pieces that an app draws one below the other:
	// a very long one at once is slow, or fails. A line that ends with its
	// block still has its line break.
	Blocks [][]Run `json:"blocks,omitempty"`
	Fields []Field `json:"fields,omitempty"`
	// Data is the picture. An app decodes it with the limits it needs: that
	// it begins like one is all that is known.
	Data []byte `json:"data,omitempty"`
	// Raw is the body as it came, in blocks too; of what is no text the
	// start in hexadecimal.
	Raw []string `json:"raw,omitempty"`
	// Cut: only the start was kept.
	Cut bool `json:"cut,omitempty"`
}

// Run is a piece of a text. Kind is how to colour it: "key", "string",
// "number", "word", "comment", "tag" or "" (as usual).
type Run struct {
	Kind string `json:"kind,omitempty"`
	Text string `json:"text"`
}

const (
	fieldsMax = 500
	hexMax    = 2 << 10
)

// Of parses what was kept of an event.
func Of(e inspect.Event) Exchange {
	x := Exchange{ReqHeaders: headers(e.ReqHeaders), RespHeaders: headers(e.RespHeaders), Changes: Changes(e)}
	if _, q, ok := strings.Cut(e.Path, "?"); ok {
		x.Query = form(q)
	}
	x.ReqBody = Protobuf(e.ReqHeaders, e.ReqData, e.ReqCut)
	if x.ReqBody == nil {
		x.ReqBody = body(e.ReqHeaders, e.ReqBody, e.ReqImage, e.ReqCut)
	}
	x.RespBody = Protobuf(e.RespHeaders, e.RespData, e.RespCut)
	if x.RespBody == nil {
		x.RespBody = body(e.RespHeaders, e.RespBody, e.RespImage, e.RespCut)
	}
	// It was read as one that is cut, but is no less than what came by now.
	if x.ReqBody != nil && e.ReqMore {
		x.ReqBody.Cut = false
	}
	if x.RespBody != nil && e.RespMore {
		x.RespBody.Cut = false
	}
	if e.HasContent && e.Done {
		if x.ReqBody == nil && (e.Sent > 0 || e.ReqWhole != nil) {
			x.ReqBody = &Body{Kind: LeftOut}
		}
		if x.RespBody == nil && e.Recv > 0 {
			x.RespBody = &Body{Kind: LeftOut}
		}
	}
	return x
}

// Message parses one message of a WebSocket (nil: it is empty).
func Message(m inspect.Message) *Body {
	if len(m.Data) > 0 {
		return numbers(m.Data, m.Cut)
	}
	return body(nil, m.Text, nil, m.Cut)
}

// numbers is the start of what is no text, in hexadecimal.
func numbers(b []byte, cut bool) *Body {
	s := dump(b)
	return &Body{Kind: Text, Blocks: blocks([]Run{{Text: s}}), Raw: rawBlocks(s), Cut: cut}
}

func dump(b []byte) string {
	s := hex.Dump(b[:min(len(b), hexMax)])
	if len(b) > hexMax {
		s += "…"
	}
	return s
}

func headers(lines []string) []Header {
	var out []Header
	for _, l := range lines {
		name, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		h := Header{Field: Field{clean(http.CanonicalHeaderKey(name)), clean(v)}}
		switch strings.ToLower(name) {
		case "cookie", "set-cookie", "strict-transport-security":
			h.Parts = parts(v, ";", "=")
		case "cache-control":
			h.Parts = parts(v, ",", "=")
		case "content-security-policy", "content-security-policy-report-only":
			h.Parts = parts(v, ";", " ")
		}
		out = append(out, h)
	}
	return out
}

func parts(v, between, equals string) []Field {
	var out []Field
	for p := range strings.SplitSeq(v, between) {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if len(out) == fieldsMax {
			return nil // the value itself says it all
		}
		name, value, _ := strings.Cut(p, equals)
		out = append(out, Field{clean(name), clean(value)})
	}
	return out
}

// form reads name=value&…; nil when it has too many of them.
func form(s string) []Field {
	var out []Field
	for p := range strings.SplitSeq(s, "&") {
		if p == "" {
			continue
		}
		if len(out) == fieldsMax {
			return nil
		}
		name, value, _ := strings.Cut(p, "=")
		out = append(out, Field{unescape(name), unescape(value)})
	}
	return out
}

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		s = u
	}
	return clean(s)
}

func body(headers []string, text string, picture []byte, cut bool) *Body {
	if len(picture) > 0 {
		b := &Body{Kind: Image, Format: imageFormat(picture), Data: picture, Raw: rawBlocks(hex.Dump(picture[:min(len(picture), hexMax)]))}
		if b.Format == "" { // it only says that it is one
			b.Kind, b.Data = LeftOut, nil
		}
		return b
	}
	if text == "" {
		return nil
	}
	mt, charset := contentType(headers)
	if charset == "iso-8859-1" || charset == "latin1" {
		if !utf8.ValidString(text) {
			text = latin1(text)
		}
	}
	b := &Body{Kind: Text, Cut: cut, Raw: rawBlocks(clean(text))}
	if mt == "application/x-www-form-urlencoded" {
		if b.Fields = form(text); b.Fields != nil {
			b.Kind = Form
			return b
		}
	}
	text = strings.TrimPrefix(clean(text), `\u{feff}`)
	var p pieces
	switch b.Format = format(mt, text); b.Format {
	case "JSON":
		p.json(text)
	case "SSE":
		p.events(text)
	case "HTML", "XML", "SVG":
		p.markup(text, b.Format == "HTML")
	case "JavaScript":
		p.code(text, true)
	case "CSS":
		p.code(text, false)
	default:
		p.add("", text)
	}
	b.Blocks = blocks(p.done())
	return b
}

func contentType(headers []string) (mt, charset string) {
	for _, l := range headers {
		name, v, _ := strings.Cut(l, ":")
		if !strings.EqualFold(name, "content-type") {
			continue
		}
		mt, params, err := mime.ParseMediaType(v)
		if err != nil {
			mt, _, _ = strings.Cut(v, ";")
			mt = strings.ToLower(strings.TrimSpace(mt))
		}
		return mt, strings.ToLower(params["charset"])
	}
	return "", ""
}

func format(mt, text string) string {
	start := strings.TrimSpace(text)
	switch {
	case mt == "image/svg+xml":
		return "SVG"
	case mt == "text/event-stream":
		return "SSE"
	case strings.HasSuffix(mt, "json"), strings.HasSuffix(mt, "json5"), strings.HasSuffix(mt, "json-seq"):
		return "JSON"
	// Much JSON is sent as something else.
	case start != "" && (start[0] == '{' || start[0] == '[') && json.Valid([]byte(start)):
		return "JSON"
	case mt == "text/html", mt == "application/xhtml+xml":
		return "HTML"
	case strings.HasSuffix(mt, "xml"):
		return "XML"
	case strings.HasSuffix(mt, "javascript"), mt == "application/ecmascript":
		return "JavaScript"
	case mt == "text/css":
		return "CSS"
	}
	return ""
}

// imageFormat goes by the first bytes: what the site says may be wrong.
func imageFormat(b []byte) string {
	at := func(i int, s string) bool { return len(b) >= i+len(s) && string(b[i:i+len(s)]) == s }
	switch {
	case at(0, "\x89PNG\r\n\x1a\n"):
		return "PNG"
	case at(0, "\xff\xd8\xff"):
		return "JPEG"
	case at(0, "GIF87a"), at(0, "GIF89a"):
		return "GIF"
	case at(0, "RIFF") && at(8, "WEBP"):
		return "WebP"
	case at(4, "ftypavif"), at(4, "ftypavis"):
		return "AVIF"
	case at(4, "ftyphei"), at(4, "ftypmif1"):
		return "HEIF"
	case at(0, "BM") && len(b) > 26:
		return "BMP"
	case at(0, "\x00\x00\x01\x00"):
		return "ICO"
	}
	return ""
}

func latin1(s string) string {
	var b strings.Builder
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

// clean writes out the characters that do not show or turn the text around,
// as the apps do elsewhere, but keeps lines and tabs.
func clean(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	odd := func(r rune) bool {
		switch r {
		case '\n', '\t', 0x200C, 0x200D: // the last two join emoji and letters
			return false
		}
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	}
	if strings.IndexFunc(s, odd) < 0 {
		return s
	}
	var b bytes.Buffer
	for _, r := range s {
		if odd(r) {
			b.WriteString(written(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
