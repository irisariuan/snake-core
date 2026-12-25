package sitelist

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/shared/content"
)

// Make is a rule that a person makes from a request, as a form has it. Line
// writes it.
type Make struct {
	Do string `json:"do"` // "block", "change" or "fake"
	// Host and Path (as in the request, still escaped and without the query)
	// are the request's. Whole: the rule is for all of the site.
	Host  string `json:"-"`
	Path  string `json:"-"`
	Whole bool   `json:"whole,omitempty"`
	// Method: only for requests with this one; "": for all.
	Method string `json:"method,omitempty"`

	// The rest is for "change". What is changed: a "text", a "header" or a
	// "field" of JSON, In content.Upload or content.Download.
	What string `json:"what,omitempty"`
	In   string `json:"in,omitempty"`
	// Part of the message a text is in, as part= has it.
	Part string `json:"part,omitempty"`
	// Find is the text, or the field: user.name.
	Find string `json:"find,omitempty"`
	// Name of the header.
	Name string `json:"name,omitempty"`
	// To is what is put there; Remove: nothing, it is taken out.
	To     string `json:"to,omitempty"`
	Remove bool   `json:"remove,omitempty"`
}

var (
	errMakeDo   = errors.New("choose what the rule does")
	errMakeTo   = errors.New("write what to put there, or choose to remove it")
	errMakeFind = errors.New("write the text to look for")
	errMakeName = errors.New("write the name of the header")
)

// Site is where the rule is for, as it stands in a line. wider: the address
// cannot be written there as it is, so it takes others that begin like it too.
// The root has no path of its own: it is the whole site.
func (m Make) Site() (site string, wider bool) {
	host := strings.TrimSuffix(strings.ToLower(m.Host), ".")
	if m.Whole || m.Path == "" || m.Path == "/" {
		return host, !m.Whole
	}
	path, err := url.PathUnescape(m.Path)
	if err != nil {
		return host, true
	}
	// Escaped again, all that means something in a line is out of the way.
	plain := path
	end := strings.IndexFunc(path, func(r rune) bool { return r == '*' || r == '?' || r == '#' || unicode.IsSpace(r) || r == 0 })
	if end >= 0 {
		plain = path[:end]
	}
	if len(plain) > maxMadePath {
		end = strings.LastIndexByte(plain[:maxMadePath], '/') + 1
		plain = plain[:end]
	}
	if site = host + (&url.URL{Path: plain}).EscapedPath(); strings.Contains(site, ";") {
		site = strings.ReplaceAll(site, ";", "%3B")
	}
	if end >= 0 {
		if plain == "/" {
			return host, true
		}
		return site + "*", true
	}
	return site, false
}

// maxMadePath: a line takes 512, compared without escapes.
const maxMadePath = 500

// Fake is the form of a fake: line for the request.
func (m Make) Fake() Fake {
	f := Fake{Status: 200}
	f.Site, _ = m.Site()
	if m.Method != "" {
		f.Methods = []string{m.Method}
	}
	return f
}

// Line writes the line. An error says what is wrong with the form.
func (m Make) Line() (string, error) {
	site, _ := m.Site()
	var o []string
	opt := func(k, v string) {
		if v != "" {
			o = append(o, k+"="+Quote(v))
		}
	}
	verb, rest := "", ""
	switch m.Do {
	case "block":
		verb = drop
	case "fake":
		return m.Fake().Line()
	case "change":
		switch {
		case m.In != content.Upload && m.In != content.Download:
			return "", errMakeDo
		case !m.Remove && m.To == "":
			return "", errMakeTo
		case m.What == "header":
			name := strings.TrimSpace(m.Name)
			if name == "" {
				return "", errMakeName
			}
			opt("in", m.In)
			if verb = header; m.Remove {
				rest = ";" + content.DeleteHeader + ":" + Quote(name)
			} else {
				rest = ";" + content.SetHeader + ":" + Quote(name+": "+m.To)
			}
		case m.Find == "":
			if m.What == fieldKey {
				return "", errNoField
			}
			return "", errMakeFind
		case m.What == textKey, m.What == fieldKey:
			opt("in", m.In)
			to := Quote(m.To)
			if m.What == textKey {
				opt("part", m.Part)
			} else {
				// Quotation marks that the person wrote say that it is a text.
				var text string
				if json.Unmarshal([]byte(m.To), &text) == nil {
					if to = Quote(text); !quoteMark(to[0]) {
						to = `"` + to + `"`
					}
				}
			}
			if verb = replace; m.Remove {
				verb, to = remove, ""
			}
			rest = ";" + m.What + ":" + Quote(m.Find)
			if !m.Remove {
				rest += ";to:" + to
			}
		default:
			return "", errMakeDo
		}
	default:
		return "", errMakeDo
	}
	opt("method", m.Method)
	line := verb
	if len(o) > 0 {
		line += "[" + strings.Join(o, ";") + "]"
	}
	line += ":" + site + rest
	if strings.ContainsAny(line, "\r\n") {
		return "", errMakeFind
	}
	_, err := Read(line)
	return line, err
}
