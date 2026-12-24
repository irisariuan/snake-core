package extension

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Shown is a line of a text as a person looks at it: what changed, and nothing
// that cannot be seen.
type Shown struct {
	// Kind is "+" for a line that is new, "-" for one that is gone, else "".
	Kind string `json:"kind,omitempty"`
	// Number is its number in the text as it is now; 0: it is gone.
	Number int    `json:"number,omitempty"`
	Text   string `json:"text"`
}

const (
	// linesMost is the most lines and lineMost the longest one of a message.
	// Code is always shown whole.
	linesMost = 3000
	lineMost  = 2000
	// compareMost bounds the work of comparing two texts line by line.
	compareMost = 1 << 20
)

// CodeLines shows the code of an extension; before, if not nil, is the code it
// takes the place of.
func CodeLines(code string, before *string) []Shown {
	if before == nil {
		return shown(changes(nil, split(code)), "")
	}
	return shown(changes(split(*before), split(code)), "+")
}

// MessageLines shows what became of a message; after nil: nothing did.
func MessageLines(before Message, after *Message) []Shown {
	was := bounded(messageText(before))
	if after == nil {
		return shown(changes(nil, was), "")
	}
	return shown(changes(was, bounded(messageText(*after))), "+")
}

// ConnectionLines shows what function connection is told.
func ConnectionLines(c Connection) []Shown {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil
	}
	return shown(changes(nil, bounded(string(b))), "")
}

func split(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

// bounded is s in lines, as much of it as one looks at.
func bounded(s string) []string {
	lines := split(s)
	if n := len(lines) - linesMost; n > 0 {
		lines = append(lines[:linesMost:linesMost], fmt.Sprintf("… (+%d)", n))
	}
	for i, l := range lines {
		if len(l) > lineMost {
			lines[i] = strings.ToValidUTF8(l[:lineMost], "") + fmt.Sprintf("… (+%d)", len(l)-lineMost)
		}
	}
	return lines
}

func messageText(m Message) string {
	var b strings.Builder
	if m.Status != 0 {
		b.WriteString(strconv.Itoa(m.Status) + "\n")
	} else {
		b.WriteString(m.Method + " " + m.URL + "\n")
	}
	names := make([]string, 0, len(m.Headers))
	for name := range m.Headers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, v := range m.Headers[name] {
			b.WriteString(name + ": " + v + "\n")
		}
	}
	if m.Body != nil && *m.Body != "" {
		b.WriteString("\n")
		// One long line would only say that something changed.
		var nice bytes.Buffer
		if t := strings.TrimSpace(*m.Body); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			if json.Indent(&nice, []byte(t), "", "  ") == nil && nice.Len() < 8*len(t)+1<<10 {
				b.Write(nice.Bytes())
				return b.String()
			}
		}
		b.WriteString(*m.Body)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// changes compares two texts. All of now is in it, and what is gone.
func changes(was, now []string) (out []Shown) {
	start := 0
	for start < len(was) && start < len(now) && was[start] == now[start] {
		start++
	}
	end := 0
	for end < len(was)-start && end < len(now)-start && was[len(was)-1-end] == now[len(now)-1-end] {
		end++
	}
	n := 0
	add := func(kind, text string) {
		l := Shown{Kind: kind, Text: text}
		if kind != "-" {
			n++
			l.Number = n
		}
		out = append(out, l)
	}
	for _, l := range now[:start] {
		add("", l)
	}
	a, b := was[start:len(was)-end], now[start:len(now)-end]
	if len(a) > 0 && len(b) > 0 && len(a) <= compareMost/len(b) {
		// same[i][j]: how many lines a[i:] and b[j:] can have in common.
		w := len(b) + 1
		same := make([]int32, (len(a)+1)*w)
		for i := len(a) - 1; i >= 0; i-- {
			for j := len(b) - 1; j >= 0; j-- {
				if a[i] == b[j] {
					same[i*w+j] = same[(i+1)*w+j+1] + 1
				} else {
					same[i*w+j] = max(same[(i+1)*w+j], same[i*w+j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(a) && j < len(b) {
			switch {
			case a[i] == b[j]:
				add("", b[j])
				i, j = i+1, j+1
			case same[(i+1)*w+j] >= same[i*w+j+1]:
				add("-", a[i])
				i++
			default:
				add("+", b[j])
				j++
			}
		}
		a, b = a[i:], b[j:]
	}
	for _, l := range a {
		add("-", l)
	}
	for _, l := range b {
		add("+", l)
	}
	for _, l := range now[len(now)-end:] {
		add("", l)
	}
	return out
}

// shown makes what cannot be seen visible. added is the kind of a line that
// is only in the new text: none if there was no other.
func shown(lines []Shown, added string) []Shown {
	for i := range lines {
		if lines[i].Kind == "+" {
			lines[i].Kind = added
		}
		lines[i].Text = visible(lines[i].Text)
	}
	return lines
}

// visible writes characters that hide or turn around others as their code: a
// person decides by what they see.
func visible(s string) string {
	odd := func(r rune) bool {
		return r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Variation_Selector) || r == 0x3164 || r == 0xFFA0 || r == 0x115F || r == 0x1160)
	}
	if strings.IndexFunc(s, odd) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if odd(r) {
			fmt.Fprintf(&b, "\\u{%X}", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
