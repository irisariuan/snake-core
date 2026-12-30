package tryrule

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/inspect"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// Made is a rule made from a request.
type Made struct {
	Line    string `json:"line,omitempty"`
	Warning string `json:"warning,omitempty"`
	// Error is what is wrong with the form.
	Error string `json:"error,omitempty"`
	// Wider: a line cannot say the address as it is, so the rule is also for
	// others that begin like it. The root of a site is all of the site.
	Wider bool `json:"wider,omitempty"`
	// Fake is the form of a fake: line, with the site's answer to begin with.
	// The app shows it in place of the line.
	Fake *sitelist.Fake `json:"fake,omitempty"`
}

// fakeBody is how much of the site's answer goes in a fake one, which has to
// fit in a line.
const fakeBody = 48 << 10

// Make writes the rule for the event id of a hub.
func Make(h *inspect.Hub, id uint64, m sitelist.Make) (Made, error) {
	ev, req, answer, answered, err := h.Came(id, fakeBody)
	if err != nil {
		return Made{}, err
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return Made{}, errAddress
	}
	m.Host, m.Path = ev.Host, u.EscapedPath()
	var out Made
	_, out.Wider = m.Site()
	line, err := m.Line()
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	if m.Do == "fake" {
		f := m.Fake()
		if answered && answer.Status >= 200 {
			f.Status = answer.Status
			if t := answer.Header("content-type"); content.CheckHeader("Content-Type", t) == nil {
				f.Type = t
			}
			if answer.State == "" && !answer.Data && content.HasBody(answer.Status) && utf8.ValidString(answer.Body) {
				f.Body = answer.Body
			}
		}
		if _, err := f.Line(); err != nil {
			f = m.Fake() // the site's answer cannot be written in a line
		}
		out.Fake = &f
		return out, nil
	}
	l, err := sitelist.Read(line)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	out.Line, out.Warning = strings.TrimSpace(line), l.Warning
	return out, nil
}
