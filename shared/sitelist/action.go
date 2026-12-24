package sitelist

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/match"
)

// Lines that do something with the traffic of a site:
//
//	site:example.com/ads;block
//	site:example.com;block:text
//	site:example.com;record:text
//	site:example.com;replace:old;to:new
//	site[in=upload;part=headers]:example.com;block:text
//	site[global=true]:;replace:old;to:new
//
// Such a line opens its site too. With global=true it is for every site that
// other lines open, and opens none itself; what may stand in front of the
// action is then only a path. site: can be left out where there are no
// options.
//
// block and record without a text are for every request, with one for the
// address, the headers and the body, both ways. replace is for the body of
// what the site sends. in= and part= say otherwise. The text goes on to the
// end of the line, a # in it included. Texts are matched without regard to
// case, or with regex=true as regular expressions; the replacement then has
// $1 for a group, and \n, \t and \s for a new line, a tab and a space.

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
	errSiteOpts = errors.New("write the options as in site[in=upload;part=body]:example.com;block:text")
	errNoAction = errors.New("options need something to do, as in site[in=upload]:example.com;block:text")
	errNotDo    = errors.New("a site behind ! is never opened, so nothing can be done with its traffic")
	errGlobal   = errors.New("global=true is for every site that other lines open: write only a path in front of the action, or nothing")
	errNoSite   = errors.New("write a site, as in " + actionExample)
	errNoText   = errors.New("write the text to look for, as in " + actionExample)
	errTo       = errors.New("say what to put in its place, as in site:example.com;replace:old;to:new")
	errVerb     = errors.New("behind a site and a semicolon goes block, record or replace, as in " + actionExample)
	errPath     = errors.New("the path is too long or has spaces in it")
	errEmpty    = errors.New("the regular expression matches the empty text")
	errURLDown  = errors.New("part=url goes with in=upload: an answer has no address")
	errWholeOpt = errors.New("in=, part= and regex= need a text to look for, as in site[in=upload]:example.com;block:text")
)

const (
	hashText = "the text goes on to the end of the line, with the # in it"
	onlyPath = "a site is opened as a whole: a path counts only in front of ;block, ;record or ;replace"
)

var (
	siteRe   = regexp.MustCompile(`(?i)^site\s*[:\[]`)
	actionRe = regexp.MustCompile(`(?i);\s*(block|record|replace)\s*(:|$|\s#)`)
	toRe     = regexp.MustCompile(`(?i);\s*to\s*:`)
)

// Span is a stretch of a line: bytes From to To.
type Span struct{ From, To int }

// Text of the span.
func (s Span) in(line string) string { return line[s.From:s.To] }

// Parts is where the parts of a line are, for an editor.
type Parts struct {
	Not bool
	// Head is site: or site[options]:, Opts what is in the brackets.
	Head, Opts Span
	HasOpts    bool
	// Where is the site.
	Where Span
	// Word is ;block, ;record: or ;replace: with its semicolon and colon,
	// Verb the word in lower case; "": there is none.
	Word  Span
	Verb  string
	Colon bool
	// Text is what to look for, To ;to: and With what is behind it.
	Text, To, With Span
	HasTo          bool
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

// Cut finds the parts of a line that has site: in front or an action behind.
// ok is false for any other line. An error is about the options' brackets.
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
		p.Head.From = at
		at += strings.IndexAny(line[at:], ":[")
		if line[at] == '[' {
			p.HasOpts = true
			p.Opts.From = at + 1
			end := strings.Index(line[at:all.To], "]:")
			if end < 0 {
				p.Opts.To, p.Head.To = all.To, all.To
				return p, true, errSiteOpts
			}
			at += end
			p.Opts.To = at
			at++
		}
		at++
		p.Head.To = at
	}
	end := all.To
	if found := actionRe.FindAllStringSubmatchIndex(line[at:all.To], -1); len(found) > 0 {
		loc := found[0]
		if !p.global(line) {
			// A regular expression for the site may have ; in it.
			if i := slices.IndexFunc(found, func(loc []int) bool { return wholeRegex(strings.TrimSpace(line[at : at+loc[0]])) }); i > 0 {
				loc = found[i]
			}
		}
		ok = true
		p.Verb = strings.ToLower(line[at+loc[2] : at+loc[3]])
		p.Colon = line[at+loc[4]:at+loc[5]] == ":"
		p.Word = Span{at + loc[0], at + loc[3]}
		if p.Colon {
			p.Word.To = at + loc[5]
			p.Text = trim(line, p.Word.To, all.To)
		}
		end = p.Word.From
	}
	p.Where = trim(line, at, end)
	if p.Verb == content.Replace {
		if loc := toRe.FindStringIndex(p.Text.in(line)); loc != nil {
			from := p.Text.From
			p.HasTo = true
			p.To = Span{from + loc[0], from + loc[1]}
			p.With = trim(line, p.To.To, all.To)
			p.Text = trim(line, from, p.To.From)
		}
	}
	return p, ok, nil
}

func (p *Parts) global(line string) bool {
	return p.HasOpts && strings.Contains(strings.ToLower(p.Opts.in(line)), "global")
}

func wholeRegex(s string) bool {
	if len(s) < 3 || s[0] != '/' || s[len(s)-1] != '/' {
		return false
	}
	_, err := regexp.Compile(s[1 : len(s)-1])
	return err == nil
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
	in, part      string
	regex, global bool
	apps          []string
}

func boolean(k, v string) (bool, error) {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false, not %q", k, v)
}

func (t cutLine) options() (o options, err error) {
	if !t.HasOpts {
		return o, nil
	}
	seen := map[string]bool{}
	for _, kv := range strings.Split(t.Opts.in(t.line), ";") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if !ok || v == "" {
			return o, fmt.Errorf("option %q needs a value (name=value)", kv)
		}
		if seen[k] && k != "app" {
			return o, fmt.Errorf("the option %s= stands there twice", k)
		}
		seen[k] = true
		switch k {
		case "in":
			if o.in = strings.ToLower(v); o.in != content.Upload && o.in != content.Download {
				return o, fmt.Errorf("in must be upload or download, not %q", v)
			}
		case "part":
			if o.part = strings.ToLower(v); o.part != content.URL && o.part != content.Headers && o.part != content.Body {
				return o, fmt.Errorf("part must be url, headers or body, not %q", v)
			}
		case "regex":
			o.regex, err = boolean(k, v)
		case "global":
			o.global, err = boolean(k, v)
		case "app":
			o.apps = append(o.apps, v)
		default:
			err = fmt.Errorf("unknown option %q (in, part, regex, global, app)", k)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// splitPath cuts the path off a site. A regular expression has none.
func splitPath(s string) (site, path string, err error) {
	if strings.HasPrefix(s, "re:") || strings.HasPrefix(s, "/") && wholeRegex(s) || strings.HasPrefix(s, "||") {
		return s, "", nil
	}
	lo := strings.ToLower(s)
	for _, p := range []string{"https://", "http://"} {
		if strings.HasPrefix(lo, p) {
			s = s[len(p):]
			break
		}
	}
	i := strings.IndexByte(s, '/')
	if i <= 0 {
		return s, "", nil
	}
	site, path = s[:i], s[i:]
	if j := strings.IndexAny(path, "?#"); j >= 0 {
		path = path[:j]
	}
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	if path == "/" || path == "/*" {
		path = ""
	}
	if len(path) > 512 || strings.ContainsAny(path, " \t\x00") {
		return "", "", errPath
	}
	return site, path, nil
}

func (t cutLine) read() (Line, error) {
	where := t.Where.in(t.line)
	o, err := t.options()
	if err != nil {
		return Line{}, err
	}
	not := ""
	if t.Not {
		not = "!"
	}
	if t.Verb == "" {
		where = match.StripComment(where)
		switch {
		case t.HasOpts:
			return Line{}, errNoAction
		case where == "":
			return Line{}, errNoSite
		case strings.Contains(where, ";") && !strings.HasPrefix(where, "/") && !strings.HasPrefix(where, "re:"):
			return Line{}, errVerb
		case strings.HasPrefix(where, "!"):
			return Line{}, errors.New("write ! in front of site:")
		}
		l, err := readSite(not + where)
		if _, path, perr := splitPath(where); err == nil && perr == nil && path != "" && l.Warning == "" {
			l.Warning = onlyPath
		}
		return l, err
	}
	if t.Not || strings.HasPrefix(where, "!") {
		return Line{}, errNotDo
	}
	a := &Action{Global: o.global, Apps: o.apps}
	l := Line{Action: a}
	host := func(string) bool { return true }
	path := ""
	if o.global {
		if where == "*" || where == "**" {
			where = ""
		}
		if where != "" && where[0] != '/' {
			return Line{}, errGlobal
		}
		if where != "" {
			if _, path, err = splitPath("*" + where); err != nil {
				return Line{}, err
			}
		}
	} else {
		site := where
		if site, path, err = splitPath(where); err != nil {
			return Line{}, err
		}
		if site == "" || site[0] == '/' && !strings.HasSuffix(site, "/") {
			return Line{}, errNoSite
		}
		s, err := readSite(site)
		if err != nil {
			return Line{}, err
		}
		if s.Blank {
			return Line{}, errNoSite
		}
		l.Pattern, l.Warning = s.Pattern, s.Warning
		host = s.Pattern.Match
	}
	text := t.Text.in(t.line)
	r := content.Rule{Host: host, Path: path, Action: t.Verb, Pattern: text, Regex: o.regex}
	in, part := o.in, o.part
	switch {
	case t.Colon && text == "":
		return Line{}, errNoText
	case !t.Colon && t.Verb == content.Replace:
		return Line{}, errTo
	case t.Verb == content.Replace && !t.HasTo:
		return Line{}, errTo
	case !t.Colon && (in != "" || part != "" || o.regex):
		return Line{}, errWholeOpt
	case !t.Colon:
		// Every request: its address always begins like this.
		if r.Name = where; r.Name == "" {
			r.Name = All
		}
		r.Pattern, r.Regex, in, part = "^https://", true, content.Upload, content.URL
	case part == content.URL && in == content.Download:
		return Line{}, errURLDown
	}
	if len(text) > maxText {
		return Line{}, fmt.Errorf("the text to look for is longer than %d characters", maxText)
	}
	if t.Verb == content.Replace {
		if r.Replace = t.With.in(t.line); len(r.Replace) > maxReplace {
			return Line{}, errors.New("the replacement is longer than 64 KB")
		}
		if o.regex {
			r.Replace = unescape.Replace(r.Replace)
		}
		if part == "" {
			part = content.Body
		}
		if in == "" && part != content.URL {
			in = content.Download
		}
	}
	for _, d := range []string{content.Upload, content.Download} {
		for _, w := range []string{content.URL, content.Headers, content.Body} {
			if in != "" && in != d || part != "" && part != w || w == content.URL && d == content.Download {
				continue
			}
			r := r
			r.Direction, r.Where = d, w
			c, err := r.Compile()
			if errors.Is(err, content.ErrEmptyMatch) {
				return Line{}, errEmpty
			} else if err != nil {
				return Line{}, fmt.Errorf("the regular expression: %w", err)
			}
			a.Rules = append(a.Rules, c)
		}
	}
	if strings.Contains(text+t.With.in(t.line), " #") {
		l.Warning = hashText
	}
	return l, nil
}

var unescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\s`, " ")
