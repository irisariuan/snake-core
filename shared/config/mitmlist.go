package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

// MITMList is a named list of lines for sites, as in Policy.MITM, that
// several policies can use (Policy.MITMLists). It can come from an address
// (Source). What that has later is not used before the person says so: such a
// list decides whose traffic Snake opens, and what it changes in it.
type MITMList struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Source      string   `json:"source,omitempty"`
	Lines       []string `json:"lines,omitempty"`
	// Waiting is what Source has now, when that is something else than Lines.
	Waiting *MITMUpdate `json:"waiting,omitempty"`
	// Skipped is the MITMUpdate.Mark of what the person did not want: it is
	// not offered again.
	Skipped string `json:"skipped,omitempty"`
	// OnlyHere keeps it on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
}

// MITMUpdate are lines for a MITMList that wait for the person's yes.
type MITMUpdate struct {
	Lines []string `json:"lines"`
	Mark  string   `json:"mark"` // LinesMark
}

// LinesMark tells lines apart from others.
func LinesMark(lines []string) string {
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:16])
}

// Offer has lines that Source has now wait for the person's yes, and reports
// whether they do: not when they are those in use, or were turned down.
func (l *MITMList) Offer(lines []string) bool {
	l.Waiting = nil
	mark := LinesMark(lines)
	if slices.Equal(lines, l.Lines) {
		l.Skipped = ""
		return false
	}
	if mark == l.Skipped {
		return false
	}
	l.Waiting = &MITMUpdate{Lines: slices.Clone(lines), Mark: mark}
	return true
}

// ErrMITMExtension is said of an extension: line in a list: it names one of
// the device's own, which the person allows policy by policy.
var ErrMITMExtension = errors.New("a list cannot use your extensions: write the line in the policy itself")

// MITMListLine checks a line of a list.
func MITMListLine(line string) error { return checkMITMListLine(sitelist.Read(line)) }

func checkMITMListLine(l sitelist.Line, err error) error {
	if err := checkSiteLine(l, err); err != nil {
		return err
	}
	if l.Action != nil && slices.ContainsFunc(l.Action.Rules, func(r *content.Rule) bool { return r.Run != nil }) {
		return ErrMITMExtension
	}
	return nil
}

// The limits of a list's texts.
const (
	mitmListName   = 100 // characters
	mitmListWords  = 300
	mitmListSource = 2048
	mitmLeftOutMax = 50
	mitmLineMax    = 16 << 10 // bytes of a line from elsewhere
	// What the patterns of a list may cost (sitelist.Cost), as in rule lists:
	// they are compiled for each policy, and a phone has little memory.
	mitmListCost = 200_000
	mitmLineCost = 5_000
	// mitmRefusedMax: with so many of them refused the text is not read on.
	mitmRefusedMax = 200
)

var errMITMNone = errors.New("this does not look like a list of MITM rules: most of its lines are none")

var errMITMCost = errors.New("the patterns in this list are too much work: use fewer or shorter ones (*, regular expressions)")

// mitmLines reads the lines of one list, within the limits.
type mitmLines struct {
	n    sitelist.Limits
	cost int
}

func (m *mitmLines) read(line string) (sitelist.Line, error) {
	c := sitelist.Cost(line, mitmLineCost)
	if c > mitmLineCost || m.cost+c > mitmListCost {
		return sitelist.Line{}, errMITMCost // before it is compiled
	}
	m.cost += c // also of one that is refused after it was compiled
	l, err := m.n.Read(line)
	return l, checkMITMListLine(l, err)
}

// validate checks the list and leaves its empty lines out.
func (l *MITMList) validate() (n sitelist.Limits, err error) {
	if l.Name = strings.TrimSpace(l.Name); l.Name == "" {
		return n, errors.New("a list of MITM rules has no name")
	}
	var m mitmLines
	if l.Lines, err = checkedLines(l.Lines, m.read); err != nil {
		return n, fmt.Errorf("MITM rule list %q: %w", l.Name, err)
	}
	if l.Waiting != nil && len(l.Waiting.Lines) > sitelist.Max {
		return n, fmt.Errorf("MITM rule list %q: more than %d sites", l.Name, sitelist.Max)
	}
	return m.n, nil
}

// CheckMITMLists checks the lists, and the policies' lines with those of
// their lists. The policies' own are checked before. The router, which has
// settings of its own, gives it only these parts of the policies.
func (c *Config) CheckMITMLists() error {
	type size struct {
		lines int
		n     sitelist.Limits
	}
	lists := map[string]size{}
	c.MITMLists = slices.Clone(c.MITMLists) // the settings in use may have the same
	for i := range c.MITMLists {
		l := &c.MITMLists[i]
		n, err := l.validate()
		if err != nil {
			return err
		}
		if _, twice := lists[l.Name]; twice {
			return fmt.Errorf("MITM rule list %q exists twice", l.Name)
		}
		lists[l.Name] = size{len(l.Lines), n}
	}
	for i := range c.Policies {
		p := &c.Policies[i]
		if len(p.MITMLists) == 0 {
			continue
		}
		all := size{lines: len(p.MITM)}
		for _, line := range p.MITM {
			all.n.Read(line) // checked before
		}
		var names []string
		for _, n := range p.MITMLists {
			if n = strings.TrimSpace(n); slices.Contains(names, n) {
				continue // its lines would do their work twice
			}
			l, ok := lists[n]
			if !ok {
				return fmt.Errorf("policy %q: unknown MITM rule list %q", p.Name, n)
			}
			err := all.n.Add(l.n)
			if all.lines += l.lines; all.lines > sitelist.Max {
				err = fmt.Errorf("more than %d sites", sitelist.Max)
			}
			if err != nil {
				return fmt.Errorf("policy %q: its MITM rules are too many together with the list %q: %w", p.Name, n, err)
			}
			names = append(names, n)
		}
		p.MITMLists = names
	}
	return nil
}

// MITMList returns the list with this name.
func (c *Config) MITMList(name string) (MITMList, bool) {
	i := slices.IndexFunc(c.MITMLists, func(l MITMList) bool { return l.Name == name })
	if i < 0 {
		return MITMList{}, false
	}
	return c.MITMLists[i], true
}

// SiteLines are a policy's lines for sites, its own first, then those of its
// lists in their order. "!" in one of them leaves a site out of all.
func (c *Config) SiteLines(p Policy) []string {
	if len(p.MITMLists) == 0 {
		return p.MITM
	}
	out := slices.Clone(p.MITM)
	for _, n := range p.MITMLists {
		if l, ok := c.MITMList(n); ok {
			out = append(out, l.Lines...)
		}
	}
	return out
}

// SameMITMLists reports whether two sets of lists say the same.
func SameMITMLists(a, b []MITMList) bool {
	return slices.EqualFunc(a, b, func(x, y MITMList) bool {
		wait := (x.Waiting == nil) == (y.Waiting == nil)
		if wait && x.Waiting != nil {
			wait = x.Waiting.Mark == y.Waiting.Mark && slices.Equal(x.Waiting.Lines, y.Waiting.Lines)
		}
		return wait && x.Name == y.Name && x.Description == y.Description && x.Source == y.Source &&
			x.Skipped == y.Skipped && slices.Equal(x.Lines, y.Lines)
	})
}

// LeftOutLine is a line of a text that is none of a list's (1-based).
type LeftOutLine struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

// ReadMITM is a list read from a text.
type ReadMITM struct {
	List MITMList `json:"list"`
	Mark string   `json:"mark"` // of its lines
	// LeftOut are the first lines that could not be used, LeftOutCount how
	// many there are.
	LeftOut      []LeftOutLine `json:"left_out"`
	LeftOutCount int           `json:"left_out_count"`
}

// ReadMITMList reads the text of a list from elsewhere: a line each, and
// "@name", "@description" and "@source" as in a .rules file. Lines that
// cannot be used are left out. One that says what to leave alone and cannot be
// read fails the whole text: without it more sites would be opened than its
// author wants. check says what is wrong with a line beyond MITMListLine; nil:
// nothing.
func ReadMITMList(text string, check func(sitelist.Line) error) (ReadMITM, error) {
	got := ReadMITM{LeftOut: []LeftOutLine{}}
	l := &got.List
	var m mitmLines
	costly := 0
	var lost error // a line that leaves a site alone and cannot be used
	seen := map[string]bool{}
	rules := 0
	text = strings.ToValidUTF8(strings.TrimPrefix(text, "\uFEFF"), "\uFFFD")
	text = lineEnds.Replace(text)
	at := 0
	for line := range strings.SplitSeq(text, "\n") {
		at++
		if line = strings.TrimLeftFunc(strings.TrimSpace(line), hidden); line == "" {
			continue
		}
		if words, ok := strings.CutPrefix(line, "@"); ok {
			key, val, _ := strings.Cut(words, " ")
			val = strings.TrimSpace(val)
			known := true
			switch strings.ToLower(key) {
			case "name":
				l.Name = shown(val, mitmListName)
			case "description":
				l.Description = shown(val, mitmListWords)
			case "source":
				if u, err := url.Parse(val); err == nil && len(val) <= mitmListSource && u.Host != "" && u.Scheme == "https" {
					l.Source = val
				}
			default:
				known = false
			}
			if known {
				continue
			}
		}
		if line == mitmHeader {
			continue
		}
		var r sitelist.Line
		err := error(nil)
		if len(line) > mitmLineMax {
			err = errors.New("the line is too long")
		} else {
			if r, err = m.read(line); err == nil && check != nil {
				err = check(r)
			}
		}
		if err != nil {
			if err == errMITMCost {
				if costly++; costly > mitmRefusedMax {
					return ReadMITM{LeftOut: []LeftOutLine{}}, errMITMCost
				}
			}
			if leavesOut(line) {
				lost = cmp.Or(lost, fmt.Errorf("line %d leaves a site alone and cannot be read, so the list is not used: %w", at, err))
			}
			// A list cannot have more rules than this, so most lines are none.
			if got.LeftOutCount++; got.LeftOutCount > sitelist.Max {
				return got, errMITMNone
			}
			if len(got.LeftOut) < mitmLeftOutMax {
				got.LeftOut = append(got.LeftOut, LeftOutLine{at, shown(line, 200), shown(err.Error(), 300)})
			}
			continue
		}
		if !r.Blank {
			if r.Action == nil && seen[line] {
				continue
			}
			seen[line] = true
			rules++
		}
		if l.Lines = append(l.Lines, line); len(l.Lines) > sitelist.Max {
			return ReadMITM{LeftOut: []LeftOutLine{}}, fmt.Errorf("more than %d lines", sitelist.Max)
		}
	}
	switch {
	case rules == 0 && lost == nil:
		return got, errors.New("there is no MITM rule in it")
	case got.LeftOutCount > rules:
		return got, errMITMNone
	case lost != nil:
		return got, lost
	}
	got.Mark = LinesMark(l.Lines)
	return got, nil
}

// lineEnds writes the ends of lines alike: a ! must not hide behind one.
var lineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// hidden: a space, or a character that shows nothing.
func hidden(c rune) bool {
	return unicode.IsSpace(c) || unicode.In(c, unicode.Cf, unicode.Cc) || strings.ContainsRune("\u115F\u1160\u3164\uFFA0", c)
}

// leavesOut reports whether a line that cannot be read may say what to leave
// alone, also in the way of other lists.
func leavesOut(line string) bool {
	if sitelist.Excludes(line) || strings.HasPrefix(line, "@@") {
		return true
	}
	// A command's values may have a ! of their own.
	if p, _, _ := sitelist.Cut(line); p.Verb != "" {
		return strings.ContainsAny(line[p.Where.From:p.Where.To], notMarks)
	}
	head, _, _ := strings.Cut(line, "#")
	return strings.ContainsAny(head, notMarks)
}

// notMarks are ! and what looks like it.
const notMarks = "!\uFF01\uFE57\u01C3"

const mitmHeader = "# snake MITM rules v1"

// Text is the list as a text that ReadMITMList reads.
func (l MITMList) Text() string {
	var b strings.Builder
	b.WriteString(mitmHeader + "\n")
	for _, d := range [][2]string{{"name", l.Name}, {"description", l.Description}, {"source", l.Source}} {
		if v := strings.Join(strings.Fields(d[1]), " "); v != "" {
			b.WriteString("@" + d[0] + " " + v + "\n")
		}
	}
	for _, line := range l.Lines {
		b.WriteString(line + "\n")
	}
	return b.String()
}

// shown is s without what does not show, such as control characters, and not
// longer than most characters.
func shown(s string, most int) string {
	out := []rune{}
	for _, c := range s {
		if len(out) == most {
			break
		}
		if unicode.IsGraphic(c) && c != unicode.ReplacementChar {
			out = append(out, c)
		}
	}
	return strings.TrimSpace(string(out))
}
