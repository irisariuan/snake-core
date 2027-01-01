// Package paint tells the parts of code apart for their colours: JavaScript,
// JSON, HTML, XML and CSS. It reads only as much of a language as that takes,
// and any text will do: one that is cut, wrong or still being typed is coloured
// as far as it goes. The text itself is never changed.
package paint

import (
	"encoding/json"
	"strconv"
	"strings"
)

// The formats of Each, as an app shows them.
const (
	JSON       = "JSON"
	Events     = "SSE"
	HTML       = "HTML"
	XML        = "XML"
	SVG        = "SVG"
	JavaScript = "JavaScript"
	CSS        = "CSS"
)

// The kinds of a part. An app leaves one that it does not know plain.
const (
	Key     = "key" // a name with a value
	String  = "string"
	Number  = "number"
	Word    = "word" // of the language: if, true
	Comment = "comment"
	Tag     = "tag"
	Call    = "call" // the name of a function
)

// Format tells by its content type, and the text, what a text is; "" if it is
// none of the formats.
func Format(mediaType, text string) string {
	start := strings.TrimSpace(text)
	switch mt := mediaType; {
	case mt == "image/svg+xml":
		return SVG
	case mt == "text/event-stream":
		return Events
	case strings.HasSuffix(mt, "json"), strings.HasSuffix(mt, "json5"), strings.HasSuffix(mt, "json-seq"):
		return JSON
	// Much JSON is sent as something else.
	case start != "" && (start[0] == '{' || start[0] == '[') && json.Valid([]byte(start)):
		return JSON
	case mt == "text/html", mt == "application/xhtml+xml":
		return HTML
	case strings.HasSuffix(mt, "xml"):
		return XML
	case strings.HasSuffix(mt, "javascript"), mt == "application/ecmascript":
		return JavaScript
	case mt == "text/css":
		return CSS
	}
	return ""
}

// Each gives add the whole text in pieces, in order, with the kind of each (""
// is plain).
func Each(format, text string, add func(kind, s string)) {
	p := painter(add)
	switch format {
	case JSON:
		p.json(text)
	case Events:
		p.events(text)
	case HTML, XML, SVG:
		p.markup(text, format == HTML)
	case JavaScript:
		p.script(text)
	case CSS:
		p.style(text)
	default:
		p.add("", text)
	}
}

// most is how many pieces an editor gets: a text box is slow with more.
const most = 6000

// Painted is the answer to an editor.
type Painted struct {
	Format string `json:"format"` // "": nothing is coloured
	Parts  []Part `json:"parts"`
}

// Text colours a text that a person edits. contentType is as in a header, also
// with its charset, or "" if it is not known.
func Text(contentType, text string) Painted {
	mt, _, _ := strings.Cut(contentType, ";")
	f := Format(strings.ToLower(strings.TrimSpace(mt)), text)
	return Painted{f, Parts(f, text, most)}
}

// Part is where a coloured piece stands, in UTF-16 units as the text boxes of
// most systems count.
type Part struct {
	Start int    `json:"start"`
	Len   int    `json:"len"`
	Kind  string `json:"kind"`
}

// Parts are the coloured pieces of a text, at most most of them: what follows
// stays plain.
func Parts(format, text string, most int) []Part {
	out := []Part{}
	at := 0
	Each(format, text, func(kind, s string) {
		if len(out) == most {
			return
		}
		n := Units(s)
		if kind != "" {
			if last := len(out) - 1; last >= 0 && out[last].Kind == kind && out[last].Start+out[last].Len == at {
				out[last].Len += n
			} else {
				out = append(out, Part{at, n, kind})
			}
		}
		at += n
	})
	return out
}

// Units is the length of s in UTF-16.
func Units(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}

type painter func(kind, s string)

func (p painter) add(kind, s string) {
	if s != "" {
		p(kind, s)
	}
}

func space(c byte) bool  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }
func letter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' || c == '_' || c == '$' || c >= 0x80 }

func skipSpace(s string, i int) int {
	for i < len(s) && space(s[i]) {
		i++
	}
	return i
}

// Quoted returns the end of the string that begins at i. One that is not
// closed ends with the text, or with its line if it has to.
func Quoted(s string, i int, lines bool) int {
	q := s[i]
	for i++; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
			if s[min(i, len(s)-1)] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
		case s[i] == q:
			return i + 1
		case (s[i] == '\n' || s[i] == '\r') && !lines:
			return i
		}
	}
	return len(s)
}

func until(s string, i int, mark string) int {
	if n := strings.Index(s[min(i, len(s)):], mark); n >= 0 {
		return min(i, len(s)) + n + len(mark)
	}
	return len(s)
}

func (p painter) json(s string) {
	for i := 0; i < len(s); {
		c, end, kind := s[i], i+1, ""
		switch {
		case c == '"':
			end, kind = Quoted(s, i, false), String
			if n := skipSpace(s, end); n < len(s) && s[n] == ':' {
				kind = Key
			}
		case digit(c), c == '-', letter(c):
			for end < len(s) && (digit(s[end]) || letter(s[end]) || strings.IndexByte("+-.", s[end]) >= 0) {
				end++
			}
			if kind = Word; digit(c) || c == '-' {
				kind = Number
			}
		}
		p.add(kind, s[i:end])
		i = end
	}
}

// events colours server-sent events: the names of their fields, and JSON in
// them.
func (p painter) events(s string) {
	for line := range strings.Lines(s) {
		i := strings.IndexByte(line, ':')
		switch {
		case i == 0:
			p.add(Comment, line)
			continue
		case i < 0:
			p.add("", line)
			continue
		}
		p.add(Key, line[:i])
		p.add("", ":")
		if v := line[i+1:]; strings.HasPrefix(strings.TrimSpace(v), "{") || strings.HasPrefix(strings.TrimSpace(v), "[") {
			p.json(v)
		} else {
			p.add("", v)
		}
	}
}

func (p painter) markup(s string, html bool) {
	for i := 0; i < len(s); {
		if s[i] != '<' || i+1 == len(s) || !letter(s[i+1]) && !strings.ContainsRune("/!?", rune(s[i+1])) {
			end := len(s)
			if n := strings.IndexByte(s[i+1:], '<'); n >= 0 {
				end = i + 1 + n
			}
			p.add("", s[i:end])
			i = end
			continue
		}
		if strings.HasPrefix(s[i:], "<!--") {
			end := until(s, i+4, "-->")
			p.add(Comment, s[i:end])
			i = end
			continue
		}
		if strings.HasPrefix(s[i:], "<![CDATA[") {
			end := until(s, i, "]]>")
			p.add(String, s[i:end])
			i = end
			continue
		}
		end := i + 2
		for end < len(s) && !space(s[end]) && s[end] != '>' && s[end] != '/' {
			end++
		}
		name := strings.ToLower(s[i+1 : end])
		p.add(Tag, s[i:end])
		i = p.attributes(s, end)
		if html && (name == "script" || name == "style") {
			end := len(s)
			if n := closing(s[i:], name); n >= 0 {
				end = i + n
			}
			if name == "script" {
				p.script(s[i:end])
			} else {
				p.style(s[i:end])
			}
			i = end
		}
	}
}

// closing finds </name, in any case.
func closing(s, name string) int {
	for i := 0; ; i += 2 {
		n := strings.Index(s[i:], "</")
		if n < 0 {
			return -1
		}
		i += n
		if end := i + 2 + len(name); end <= len(s) && strings.EqualFold(s[i+2:end], name) {
			return i
		}
	}
}

// attributes colours the rest of a tag and returns its end.
func (p painter) attributes(s string, i int) int {
	value := false
	for i < len(s) {
		c := s[i]
		end := i + 1
		switch {
		case c == '>':
			p.add(Tag, ">")
			return end
		case space(c):
			end = skipSpace(s, i)
			p.add("", s[i:end])
		case c == '=':
			p.add("", "=")
			value = true
			i = end
			continue
		case c == '"' || c == '\'':
			if n := strings.IndexByte(s[end:], c); n >= 0 {
				end += n + 1
			} else {
				end = len(s)
			}
			p.add(String, s[i:end])
			value = false
		case c == '/' && !value || c == '?':
			p.add(Tag, s[i:end])
		default:
			for end < len(s) && !space(s[end]) && s[end] != '>' && (value || s[end] != '=') {
				end++
			}
			kind := Key
			if value {
				kind = String
			}
			p.add(kind, s[i:end])
			value = false
		}
		i = end
	}
	return i
}

func (p painter) style(s string) {
	for i := 0; i < len(s); {
		c, end, kind := s[i], i+1, ""
		switch {
		case strings.HasPrefix(s[i:], "/*"):
			end, kind = until(s, i+2, "*/"), Comment
		case c == '"' || c == '\'':
			end, kind = Quoted(s, i, false), String
		case digit(c), c == '#':
			for end < len(s) && (digit(s[end]) || letter(s[end]) || s[end] == '.' || s[end] == '%') {
				end++
			}
			if kind = Number; c == '#' && !hexColor(s[i+1:end]) {
				kind = Tag // #name
			}
		case letter(c), c == '@', c == '-' && end < len(s) && (s[end] == '-' || letter(s[end])):
			for end < len(s) && (letter(s[end]) || digit(s[end]) || s[end] == '-') {
				end++
			}
			if c == '@' {
				kind = Word
			} else if n := skipSpace(s, end); n < len(s) && s[n] == ':' {
				kind = Key
			}
		}
		p.add(kind, s[i:end])
		i = end
	}
}

func hexColor(s string) bool {
	switch len(s) {
	case 3, 4, 6, 8:
		_, err := strconv.ParseUint(s, 16, 32)
		return err == nil
	}
	return false
}
