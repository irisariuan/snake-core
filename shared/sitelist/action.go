package sitelist

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
)

// Lines that do something with the traffic of a site:
//
//	site:example.com/ads;block
//	site:example.com;block:text
//	site:example.com;record:text
//	site:example.com;replace:old;to:new
//	site:example.com;in:upload;part:headers;block:text
//	site:mode:global;replace:old;to:new
//
// Such a line opens its site too. mode:global in place of a site is for every
// site that other lines open, and opens none itself. site: can be left out.
//
// block and record without a text are for every request, with one for the
// address, the headers and the body, both ways. replace is for the body of
// what the site sends. Options, between the site and the action, say
// otherwise: in: (upload, download), part: (url, headers, body), regex:true,
// path: (as behind the site's name) and app:. The text goes on to the end of
// the line, a # in it included. Texts are matched without regard to case, or
// with regex:true as regular expressions; the replacement then has $1 for a
// group, and \n, \t and \s for a new line, a tab and a space.

// Action is what a line does with the traffic.
type Action struct {
	// Global: for every site that is opened anyway.
	Global bool
	// Apps are the apps it is for, as rules of an apps box; none: every
	// app. The caller reads them, or refuses them where there are none.
	Apps []string
	// Rules are compiled. Their Index is that of the line, from 1.
	Rules []*content.Rule
}

// Limits, those of the content rules.
const (
	maxActions = 64
	maxText    = 1024
	maxReplace = 64 << 10
)

// Record is the action that only counts and shows the matches.
const Record = "record"

const actionExample = "site:example.com;block:text"

var (
	errBrackets = errors.New("options have no brackets: write them behind the site, as in site:example.com;in:upload;block:text")
	errNoAction = errors.New("options need something to do, as in site:example.com;in:upload;block:text")
	errNotDo    = errors.New("a site behind ! is never opened, so nothing can be done with its traffic")
	errNotFirst = errors.New("write ! in front of the line, as in !site:example.com")
	errMode     = errors.New("mode: takes only global, in place of the site: site:mode:global;block:text")
	errNoSite   = errors.New("write a site, as in " + actionExample)
	errNoText   = errors.New("write the text to look for, as in " + actionExample)
	errTo       = errors.New("say what to put in its place, as in site:example.com;replace:old;to:new")
	errPart     = errors.New("behind a site and a semicolon goes an option, or block, record or replace, as in " + actionExample)
	errColon    = errors.New("options and actions stand behind a semicolon, as in " + actionExample)
	errAfter    = errors.New("nothing can follow block or record without a text: options go in front of it, and a second action on its own line")
	errPath     = errors.New("a path starts with /, has no spaces, and * only at its end")
	errTwoPaths = errors.New("the path stands there twice")
	errQuery    = errors.New("a path ends before ? and #: to look for what is behind them, write site:example.com;part:url;block:text")
	errEmpty    = errors.New("the regular expression matches the empty text")
	errURLDown  = errors.New("part:url goes with in:upload: an answer has no address")
	errWholeOpt = errors.New("in:, part: and regex: need a text to look for, as in site:example.com;in:upload;block:text")
)

const (
	hashText  = "the text goes on to the end of the line, with the # in it"
	partText  = "all of this is the text: options go in front of the action, and a second action on its own line"
	noPort    = "the port makes no difference: it can be left out"
	onlyPath  = "a site is opened or left out as a whole: a path counts only in front of ;block, ;record or ;replace"
	oneApp    = "the site is opened for every app: app: only says for which app something is done"
	wholeSite = "apps that do not accept the certificate still reach the site: drop: in a policy blocks it for all"
)

var (
	siteRe = regexp.MustCompile(`(?i)^site\s*[:\[]`)
	modeRe = regexp.MustCompile(`(?i)^mode\s*:`)
	partRe = regexp.MustCompile(`(?i);\s*(in|part|regex|path|app|mode|block|record|replace)\s*(:|;|$)`)
	portRe = regexp.MustCompile(`^[^:]*:\d+$`)
	toRe   = regexp.MustCompile(`(?i);\s*to\s*:`)
)

// Span is a stretch of a line: bytes From to To.
type Span struct{ From, To int }

// Text of the span.
func (s Span) in(line string) string { return line[s.From:s.To] }

// Param is an option: ;in:upload.
type Param struct {
	Name string // in lower case
	// Key is ;in: with its semicolon and colon.
	Key, Value Span
	Colon      bool
}

// Parts is where the parts of a line are, for an editor.
type Parts struct {
	Not bool
	// Head is site: in front.
	Head Span
	// Where is the site, or mode:global.
	Where  Span
	Global bool
	Params []Param
	// Word is ;block, ;record: or ;replace: with its semicolon and colon,
	// Verb the word in lower case; "": there is none.
	Word  Span
	Verb  string
	Colon bool
	// Text is what to look for, To ;to: and With what is behind it.
	Text, To, With Span
	HasTo          bool
	// Comment is what is behind " #".
	Comment Span
}

// trim leaves out the spaces around.
func trim(line string, from, to int) Span {
	for from < to && (line[from] == ' ' || line[from] == '\t') {
		from++
	}
	for from < to && (line[to-1] == ' ' || line[to-1] == '\t' || line[to-1] == '\r') {
		to--
	}
	return Span{from, to}
}

// stop is where the part of a line that begins at from ends: at a semicolon,
// a comment or to.
func stop(line string, from, to int) int {
	for i := from; i < to; i++ {
		if line[i] == ';' || line[i] == ' ' && i+1 < to && line[i+1] == '#' {
			return i
		}
	}
	return to
}

// Cut finds the parts of a line that has site: in front or something behind
// its site. ok is false for any other line. An error is about brackets.
func Cut(line string) (p Parts, ok bool, err error) {
	all := trim(line, 0, len(line))
	at := all.From
	if at < all.To && line[at] == '#' {
		return p, false, nil
	}
	if at < all.To && line[at] == '!' {
		p.Not = true
		at = trim(line, at+1, all.To).From
	}
	if siteRe.MatchString(line[at:all.To]) {
		ok = true
		p.Head = Span{at, at + strings.IndexAny(line[at:], ":[") + 1}
		if at = p.Head.To; line[at-1] == '[' {
			p.Where = trim(line, at, all.To)
			return p, true, errBrackets
		}
	} else if command.MatchString(line[at:all.To]) {
		return p, false, nil // a rule of a policy
	}
	end := stop(line, at, all.To)
	p.Where = trim(line, at, end)
	if loc := modeRe.FindStringIndex(p.Where.in(line)); loc != nil {
		ok = true
		p.Global = strings.EqualFold(trim(line, p.Where.From+loc[1], p.Where.To).in(line), "global")
	}
	for end < all.To && line[end] == ';' {
		ok = true
		from := end
		end = stop(line, from+1, all.To)
		key := trim(line, from+1, end)
		o := Param{Key: Span{from, key.To}}
		if i := strings.IndexByte(key.in(line), ':'); i >= 0 {
			o.Colon, o.Key.To = true, key.From+i+1
			key = trim(line, key.From, key.From+i)
		}
		o.Name = strings.ToLower(key.in(line))
		o.Value = trim(line, o.Key.To, end)
		if p.Verb != "" || o.Name != content.Block && o.Name != Record && o.Name != content.Replace {
			p.Params = append(p.Params, o)
			continue
		}
		p.Verb, p.Word, p.Colon = o.Name, o.Key, o.Colon
		if !p.Colon {
			continue
		}
		p.Text = trim(line, p.Word.To, all.To)
		if p.Verb == content.Replace {
			if loc := toRe.FindStringIndex(line[p.Word.To:all.To]); loc != nil {
				p.HasTo = true
				p.To = Span{p.Word.To + loc[0], p.Word.To + loc[1]}
				p.With = trim(line, p.To.To, all.To)
				p.Text = trim(line, p.Word.To, p.To.From)
			}
		}
		return p, ok, nil
	}
	if end < all.To {
		p.Comment = Span{end, all.To}
	}
	return p, ok, nil
}

type cutLine struct {
	Parts
	line string
}

func cut(line string) (cutLine, bool, error) {
	p, ok, err := Cut(line)
	return cutLine{p, line}, ok, err
}

type options struct {
	in, part, path string
	regex          bool
	apps           []string
}

func (t cutLine) options() (o options, err error) {
	seen := map[string]bool{}
	for _, p := range t.Params {
		v := p.Value.in(t.line)
		if t.Verb != "" && p.Key.From > t.Word.From {
			return o, errAfter
		}
		switch p.Name {
		case "in", "part", "regex", "path", "app":
		case "mode":
			return o, errMode
		default:
			return o, errPart
		}
		if v == "" {
			return o, fmt.Errorf("%s: needs a value", p.Name)
		}
		if seen[p.Name] && p.Name != "app" {
			return o, fmt.Errorf("%s: stands there twice", p.Name)
		}
		seen[p.Name] = true
		switch p.Name {
		case "in":
			if o.in = strings.ToLower(v); o.in != content.Upload && o.in != content.Download {
				return o, fmt.Errorf("in: must be upload or download, not %q", v)
			}
		case "part":
			if o.part = strings.ToLower(v); o.part != content.URL && o.part != content.Headers && o.part != content.Body {
				return o, fmt.Errorf("part: must be url, headers or body, not %q", v)
			}
		case "regex":
			switch strings.ToLower(v) {
			case "true":
				o.regex = true
			case "false":
			default:
				return o, fmt.Errorf("regex: must be true or false, not %q", v)
			}
		case "path":
			if o.path, err = cleanPath(v); err != nil {
				return o, err
			}
		case "app":
			o.apps = append(o.apps, v)
		}
	}
	return o, nil
}

// cleanPath checks a path and writes it as it is compared.
func cleanPath(path string) (string, error) {
	if strings.ContainsAny(path, "?#") {
		return "", errQuery
	}
	star := strings.Count(path, "*")
	path, err := url.PathUnescape(path) // the path of a request is compared so
	if err == nil && strings.Count(path, "*") != star {
		return "", errPath // only a * written as such stands for anything
	}
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	if err != nil || path == "" || path[0] != '/' || len(path) > 512 || strings.ContainsAny(path, " \t\r\n\x00") || strings.Contains(path[:len(path)-1], "*") {
		return "", errPath
	}
	if path == "/" || path == "/*" {
		path = ""
	}
	return path, nil
}

// splitPath cuts the path off a site. A regular expression has none.
func splitPath(s string) (site, path string) {
	if strings.HasPrefix(s, "re:") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "||") {
		return s, ""
	}
	lo := strings.ToLower(s)
	for _, p := range []string{"https://", "http://"} {
		if strings.HasPrefix(lo, p) {
			s = s[len(p):]
			break
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

func (t cutLine) read() (Line, error) {
	where := t.Where.in(t.line)
	isMode := modeRe.MatchString(where)
	if isMode && !t.Global {
		return Line{}, errMode
	}
	if t.Verb == "" && len(t.Params) == 0 && !isMode {
		if where == "" {
			return Line{}, errNoSite
		}
		if where[0] == '!' {
			return Line{}, errNotFirst
		}
		if t.Not {
			where = "!" + where
		}
		l, err := readSite(where)
		if err == nil && l.Blank {
			err = errNoSite
		}
		return l, err
	}
	site, path := "", ""
	var s Line
	if !isMode {
		// What is wrong with the site says more than what is behind it.
		site, path = splitPath(where)
		if site == "" || site[0] == '/' && !strings.HasSuffix(site, "/") {
			return Line{}, errNoSite
		}
		var err error
		if s, err = readSite(site); err != nil {
			return Line{}, err
		}
		if s.Blank {
			return Line{}, errNoSite
		}
	}
	o, err := t.options()
	switch {
	case err != nil:
		return Line{}, err
	case t.Verb == "":
		return Line{}, errNoAction
	case t.Not || strings.HasPrefix(where, "!"):
		return Line{}, errNotDo
	}
	a := &Action{Global: t.Global, Apps: o.apps}
	l := Line{Action: a}
	r := content.Rule{Host: func(string) bool { return true }, Path: o.path, Action: t.Verb, Regex: o.regex}
	if !t.Global {
		if path != "" {
			if r.Path != "" {
				return Line{}, errTwoPaths
			}
			if r.Path, err = cleanPath(path); err != nil {
				return Line{}, err
			}
		}
		l.Pattern, l.Warning = s.Pattern, s.Warning
		r.Host = s.Pattern.Match
	}
	r.Pattern = t.Text.in(t.line)
	in, part, with := o.in, o.part, t.With.in(t.line)
	switch {
	case t.Verb == content.Replace && r.Pattern != "" && !t.HasTo, t.Verb == content.Replace && !t.Colon:
		return Line{}, errTo
	case t.Colon && r.Pattern == "":
		return Line{}, errNoText
	case !t.Colon && (in != "" || part != "" || o.regex):
		return Line{}, errWholeOpt
	case part == content.URL && in == content.Download:
		return Line{}, errURLDown
	case len(r.Pattern) > maxText:
		return Line{}, fmt.Errorf("the text to look for is longer than %d characters", maxText)
	case len(with) > maxReplace:
		return Line{}, errors.New("the replacement is longer than 64 KB")
	}
	if !t.Colon {
		// Every request: its address always begins like this.
		r.Name = strings.TrimSpace(where + " " + o.path)
		r.Pattern, r.Regex, in, part = "^https://", true, content.Upload, content.URL
	}
	if t.Verb == content.Replace {
		if r.Replace = with; o.regex {
			r.Replace = unescape.Replace(with)
		}
		if part == "" {
			part = content.Body
		}
		if in == "" && part != content.URL {
			in = content.Download
		}
	}
	c, err := r.Compile()
	if errors.Is(err, content.ErrEmptyMatch) {
		return Line{}, errEmpty
	} else if err != nil {
		return Line{}, fmt.Errorf("the regular expression: %w", err)
	}
	for _, d := range []string{content.Upload, content.Download} {
		for _, w := range []string{content.URL, content.Headers, content.Body} {
			if in != "" && in != d || part != "" && part != w || w == content.URL && d == content.Download {
				continue
			}
			c := *c
			c.Direction, c.Where = d, w
			a.Rules = append(a.Rules, &c)
		}
	}
	switch {
	case l.Warning != "":
	case t.Colon && partRe.MatchString(t.line[t.Word.To:]):
		l.Warning = partText
	case t.Colon && strings.Contains(t.line[t.Word.To:], " #"):
		l.Warning = hashText
	case len(o.apps) > 0 && !t.Global:
		l.Warning = oneApp
	case t.Verb == content.Block && !t.Colon && r.Path == "" && !t.Global:
		l.Warning = wholeSite
	}
	return l, nil
}

var unescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\s`, " ")
