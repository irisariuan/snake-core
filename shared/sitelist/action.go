package sitelist

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/content"
)

// Commands: lines that do something with the traffic of a site. They have the
// shape of the other rules, a command with its options, a site, named parts:
//
//	drop:example.com/ads
//	drop[in=upload;part=headers]:example.com;text:secret
//	record:example.com
//	record:example.com;text:token
//	replace:example.com;text:old;to:new
//	remove:example.com;text:old
//	replace:*;text:old;to:new
//	fake[status=404]:example.com;body:gone (see fake.go)
//	append:, header:, rewrite:, slow:, extension:, ;field: and conditions (see edit.go)
//
// Such a line opens its site too. "*" behind a command is every site that
// other lines open, and opens none itself; "**" is every site there is, and
// opens them all.
//
// In a path "*" is any text up to the next slash and "**" any text; at the end
// both are any text: example.com/a/*/b, example.com/new*.
//
// Without a text, drop: and record: are for every request. With one they are
// for those that have it in the address, the headers, the body or a message of
// a WebSocket, both ways; replace: and remove: are for the body of what the
// site sends. The options say otherwise: in= (upload, download), part= (url,
// headers, body, message), regex=true and app=. A value with a space or a colon
// in it goes in "", see Unquote. Texts are matched without regard to case, or
// with regex=true as regular expressions; the replacement then has $1 for a
// group, \$ for a $, and also \s for a space.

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

// The commands. Record only counts and shows the matches; remove is replace
// with nothing to put there.
const (
	drop    = "drop"
	Record  = "record"
	replace = "replace"
	remove  = "remove"
)

const textExample = "drop:example.com;text:secret"

var (
	errBrackets      = errors.New("write options as in drop[in=upload;part=body]:example.com;text:secret")
	errNotDo         = errors.New("a site behind ! is never opened, so nothing can be done with its traffic")
	errNotFirst      = errors.New("write ! in front of the line, as in !example.com")
	errNoSite        = errors.New("write a site, as in drop:example.com, * for every site that other lines open, or ** for every site")
	errNoText        = errors.New("write the text to look for, as in " + textExample)
	errTo            = errors.New("say what to put in its place, as in replace:example.com;text:old;to:new, or use remove:")
	errPart          = errors.New("behind the site goes ;text: with the text to look for, as in " + textExample)
	errPartTo        = errors.New("behind the site goes ;text: and then ;to:, as in replace:example.com;text:old;to:new")
	errNoVerb        = errors.New("say in front what to do, as in " + textExample)
	errColon         = errors.New("a site stands alone, or behind drop:, record:, replace:, remove:, append:, header:, rewrite:, slow:, extension: or fake:, as in drop:example.com")
	errWord          = errors.New("this is not a whole site name: write one such as block.example, or =block for a device with that name")
	errPath          = errors.New("a path starts with / and has no spaces, as in drop:example.com/a/*/b: * is any text up to the next /, ** any text")
	errPathStars     = fmt.Errorf("a path has at most %d times * or **", pathStars)
	errGroupPath     = errors.New("the path goes behind the parentheses, as in drop:(a.example|b.example)/shop")
	errQuery         = errors.New("a path ends before ? and #: for a parameter behind them write drop[param=\"id=1\"]:example.com")
	errEmpty         = errors.New("the regular expression matches the empty text")
	errURLDown       = errors.New("part=url goes with in=upload: an answer has no address")
	errTooLong       = errors.New("the replacement is longer than 64 KB")
	errFakeMessage   = errors.New("fake: answers a request, not a message of a WebSocket: part must be url, headers or body")
	errMessageStatus = errors.New("part=message is for WebSockets, whose status is always 101: leave status= out")
	errWholeOpt      = errors.New("in=, part= and regex= need a text to look for, as in drop[in=upload]:example.com;text:secret")
)

const (
	noPort    = "the port makes no difference: it can be left out"
	onlyPath  = "a site is opened or left out as a whole: a path counts only with something to do, as in drop:example.com/shop"
	oneApp    = "the site is opened for every app: app= only says for which app something is done"
	wholeSite = "apps that do not accept the certificate still reach the site: drop: in a policy blocks it for all"
)

var (
	verbRe = regexp.MustCompile(`(?i)^(drop|record|replace|remove|append|header|rewrite|slow|extension|fake)\s*[:\[]`)
	portRe = regexp.MustCompile(`^[^:]*:(\d+|\*)$`)
	toRe   = regexp.MustCompile(`(?i);\s*to\s*:`)
)

// Span is a stretch of a line: bytes From to To.
type Span struct{ From, To int }

// Text of the span.
func (s Span) in(line string) string { return line[s.From:s.To] }

// Param is an option: in=upload.
type Param struct {
	Name string // in lower case
	// Key is in= with its sign.
	Key, Value Span
	Set        bool // it has the sign
}

// Parts is where the parts of a line are, for an editor.
type Parts struct {
	Not bool
	// Verb is the command in lower case; "": there is none.
	Verb string
	// Head is drop: in front, or drop[ and Tail ]: around the options.
	Head, Tail Span
	Params     []Param
	// Open: the brackets are not closed. Last is then where the option begins
	// that the line ends in, and Nested says that it has open brackets itself.
	Open, Nested bool
	Last         int
	// Where is the site. Global: it is *, with a path or without: the sites
	// that other lines open.
	Where  Span
	Global bool
	// Key is ;text: and Text what is behind it, To ;to: and With what is
	// behind that: values as they are written, for Unquote. To is ;value: for
	// append:, and for fake: ;body:, which can stand there alone. By is the word
	// of Key in lower case: text, field, body (append:), to (rewrite:), run (extension:), and set, add or
	// delete (header:).
	By                  string
	Key, Text, To, With Span
	HasText, HasTo      bool
	// Other are parts between semicolons that mean nothing.
	Other []Span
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

// Cut finds the parts of a line that has a command in front or something
// behind its site. ok is false for any other line. An error is about brackets.
func Cut(line string) (p Parts, ok bool, err error) { return cutAs(line, false) }

// cutAs is Cut, with old for a line from before values had quotation marks:
// see Upgrade.
func cutAs(line string, old bool) (p Parts, ok bool, err error) {
	all := trim(line, 0, len(line))
	at := all.From
	if at < all.To && line[at] == '#' {
		return p, false, nil
	}
	if at < all.To && line[at] == '!' {
		p.Not = true
		at = trim(line, at+1, all.To).From
	}
	if verbRe.MatchString(line[at:all.To]) {
		ok = true
		p.Head = Span{at, at + strings.IndexAny(line[at:], ":[") + 1}
		p.Verb = strings.ToLower(trim(line, at, p.Head.To-1).in(line))
		if at = p.Head.To; line[at-1] == '[' {
			if at, err = p.brackets(line, all.To, old); err != nil {
				return p, true, err
			}
		}
	} else if command.MatchString(line[at:all.To]) {
		return p, false, nil // a rule of a policy
	}
	end := stop(line, at, all.To)
	p.Where = trim(line, at, end)
	if p.Verb != "" {
		site, _ := splitPath(p.Where.in(line))
		p.Global = site == All
	}
	for end < all.To && line[end] == ';' {
		ok = true
		from := end
		end = stop(line, from+1, all.To)
		key := trim(line, from+1, end)
		i := strings.IndexByte(key.in(line), ':')
		name := ""
		if i >= 0 {
			name = strings.ToLower(strings.TrimSpace(key.in(line)[:i]))
			i += key.From + 1
			if old && name == "text" {
				p.cutOld(line, Span{from, i}, all.To)
				return p, ok, nil
			}
			end = valueEnd(line, i, all.To)
		}
		switch {
		case !p.HasText && !p.HasTo && slices.Contains(keys(p.Verb), name):
			p.HasText, p.By, p.Key, p.Text = true, name, Span{from, i}, trim(line, i, end)
		case !p.HasTo && name != "" && name == p.second():
			p.HasTo, p.To, p.With = true, Span{from, i}, trim(line, i, end)
		default:
			p.Other = append(p.Other, Span{from, trim(line, from, end).To})
		}
	}
	if end < all.To {
		p.Comment = Span{end, all.To}
	}
	return p, ok, nil
}

// cutOld reads what is behind ;text: as before values had quotation marks: it
// goes on to the end of the line, and only ;to: of replace: ends it.
func (p *Parts) cutOld(line string, key Span, to int) {
	p.HasText, p.By, p.Key, p.Text = true, textKey, key, trim(line, key.To, to)
	if p.Verb != replace {
		return
	}
	if loc := toRe.FindStringIndex(line[key.To:to]); loc != nil {
		p.HasTo, p.To = true, Span{key.To + loc[0], key.To + loc[1]}
		p.With = trim(line, p.To.To, to)
		p.Text = trim(line, key.To, p.To.From)
	}
}

// brackets reads the options from behind the [ and returns where the site
// begins. old: they have no quotation marks and no escapes.
func (p *Parts) brackets(line string, to int, old bool) (int, error) {
	from, depth, value := p.Head.To, 0, false // value: behind the = of an option
	err := errBrackets
	add := func(end int) {
		o := trim(line, from, end)
		from, value = end+1, false
		if o.From == o.To {
			return
		}
		q := Param{Key: o, Value: Span{o.To, o.To}}
		if i := strings.IndexByte(o.in(line), '='); i >= 0 {
			q.Set, q.Key.To = true, o.From+i+1
			q.Value = trim(line, q.Key.To, o.To)
			o = trim(line, o.From, o.From+i)
		}
		q.Name = strings.ToLower(o.in(line))
		p.Params = append(p.Params, q)
	}
	for i := from; i < to; i++ {
		switch line[i] {
		case '\\':
			if !old {
				i++
			}
		case '=':
			if !old && !value && depth == 0 {
				if i = skipQuoted(line, i+1, to) - 1; i == to-1 && !closed(line[from:to]) {
					err = errQuoteEnd
				}
			}
			value = true
		case '[': // of an app's own options
			depth++
		case ';':
			if depth == 0 {
				add(i)
			}
		case ']':
			if depth--; depth >= 0 {
				continue
			}
			colon := trim(line, i+1, to)
			if colon.From == colon.To || line[colon.From] != ':' {
				p.Open, p.Nested = true, true
				return to, errBrackets
			}
			add(i)
			p.Tail = Span{i, colon.From + 1}
			return p.Tail.To, nil
		}
	}
	p.Last = min(from, to)
	add(to)
	p.Open, p.Nested = true, depth > 0
	return to, err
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
	in, part string
	regex    bool
	apps     []string
	fake     fakeOptions
	methods  []string
	statuses []content.Range
	// Conditions, see content.Rule.
	params, asked, answered []content.Condition
	speed                   int64
	block                   bool // onfail=block
}

func (t cutLine) options() (o options, err error) {
	seen := map[string]bool{}
	for _, p := range t.Params {
		v := p.Value.in(t.line)
		var c content.Condition
		many := repeats[p.Name] || p.Name == "app" || p.Name == "method" || p.Name == "status" && t.Verb != fake
		if t.Verb == fake && p.Name == "in" {
			return o, errFakeIn
		}
		if known := optionsOf(t.Verb); !slices.Contains(known, p.Name) {
			return o, fmt.Errorf("unknown option %q (%s)", p.Name, strings.Join(known, ", "))
		}
		if v, err = Unquote(v, false); err != nil {
			return o, err
		}
		if v == "" {
			return o, fmt.Errorf("%s= needs a value", p.Name)
		}
		if seen[p.Name] && !many {
			return o, fmt.Errorf("%s= stands there twice", p.Name)
		}
		seen[p.Name] = true
		switch p.Name {
		case "in":
			if o.in = strings.ToLower(v); o.in != content.Upload && o.in != content.Download {
				return o, fmt.Errorf("in must be upload or download, not %q", v)
			}
		case "part":
			if o.part = strings.ToLower(v); o.part != content.URL && o.part != content.Headers && o.part != content.Body && o.part != content.InMessage {
				return o, fmt.Errorf("part must be url, headers, body or message, not %q", v)
			}
		case "regex":
			switch strings.ToLower(v) {
			case "true":
				o.regex = true
			case "false":
			default:
				return o, fmt.Errorf("regex must be true or false, not %q", v)
			}
		case "app":
			o.apps = append(o.apps, v)
		case "method":
			o.methods, err = readMethods(o.methods, v)
		case "param":
			c, err = readCondition(v, '=')
			o.params = append(o.params, c)
		case "reqheader":
			c, err = readCondition(v, ':')
			o.asked = append(o.asked, c)
		case "respheader":
			c, err = readCondition(v, ':')
			o.answered = append(o.answered, c)
		case "speed":
			o.speed, err = readSpeed(v)
		case "onfail":
			if o.block = strings.EqualFold(v, "block"); !o.block {
				return o, fmt.Errorf("onfail must be block, not %q", v)
			}
		case "status":
			if t.Verb != fake {
				o.statuses, err = readStatuses(o.statuses, v)
				break
			}
			fallthrough
		default:
			_, err = o.fake.set(p.Name, v)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// cleanPath checks a path and writes it as it is compared.
// Each request to the site is compared with the path: more stars take longer.
const pathStars = 8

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
	if strings.Contains(path, "***") || strings.Contains(path, "*") && !utf8.ValidString(path) {
		return "", errPath
	}
	if strings.Count(strings.ReplaceAll(path, "**", "*"), "*") > pathStars {
		return "", errPathStars
	}
	if strings.HasSuffix(path, "**") {
		path = path[:len(path)-1] // at the end they mean the same
	}
	if err != nil || path == "" || path[0] != '/' || len(path) > 512 || strings.ContainsAny(path, " \t\r\n\x00") {
		return "", errPath
	}
	if path == "/" || path == "/*" {
		path = ""
	}
	return path, nil
}

// splitPath cuts the path off a site. A regular expression has none.
func splitPath(s string) (site, path string) {
	s = strings.TrimSpace(s) // also spaces that only look like one
	if strings.HasPrefix(s, "re:") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "||") {
		return s, ""
	}
	exact := ""
	if t, ok := strings.CutPrefix(s, "="); ok {
		exact, s = "=", strings.TrimSpace(t)
	}
	lo := strings.ToLower(s)
	for _, p := range []string{"https://", "http://"} {
		if strings.HasPrefix(lo, p) {
			s = strings.TrimSpace(s[len(p):])
			break
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		return exact + strings.TrimSpace(s[:i]), s[i:]
	}
	return exact + s, ""
}

// cutGroup reports whether a site was cut off from its path inside a group:
// (a.example/shop|b.example).
func cutGroup(site string) bool {
	return !strings.HasPrefix(site, "/") && !strings.HasPrefix(site, "re:") && strings.LastIndexByte(site, '(') > strings.LastIndexByte(site, ')')
}

// values are the text to look for and the one to put there.
func (t cutLine) values(regex bool) (text, with string, err error) {
	last := t.Text
	if t.HasTo {
		last = t.With
	}
	empty := last.To == last.From
	if t.Comment.To > 0 && (empty && t.Verb == fake && (t.HasText || t.HasTo) || !empty && !quoteMark(t.line[last.From])) {
		return "", "", errHash
	}
	if text, err = Unquote(t.Text.in(t.line), regex); err != nil {
		return "", "", err
	}
	with, err = unquote(t.With.in(t.line), false, regex && t.Verb == replace)
	return text, with, err
}

func (t cutLine) read() (Line, error) {
	where := strings.TrimSpace(t.Where.in(t.line)) // also other spaces
	// What is wrong with the site says more than what is behind it.
	site, path := splitPath(where)
	if site == "" || site[0] == '/' && !strings.HasSuffix(site, "/") {
		return Line{}, errNoSite
	}
	if t.Verb != "" && site[0] == '!' {
		return Line{}, errNotDo
	}
	if cutGroup(site) {
		return Line{}, errGroupPath
	}
	if t.Verb == extension && !t.HasText && len(t.Params) == 0 {
		return Line{}, errPartRun // maybe a policy's rule, with a name for the site
	}
	var l Line
	if !t.Global {
		var err error
		if l, err = readSite(site); err != nil {
			return Line{}, err
		}
		if l.Blank {
			return Line{}, errNoSite
		}
	}
	o, err := t.options()
	whole := !t.HasText
	switch {
	case err != nil:
		return Line{}, err
	case t.Verb == "":
		return Line{}, errNoVerb
	case t.Not:
		return Line{}, errNotDo
	case len(t.Other) > 0 && t.Verb == fake && (!t.HasTo || t.Other[0].From < t.To.From):
		return Line{}, errPartFake
	case len(t.Other) > 0 && (t.Verb == fake || t.HasText && t.Other[0].From > t.Key.From && (t.HasTo || t.second() == "")):
		return Line{}, errRest
	case len(t.Other) > 0 && t.Verb == replace:
		return Line{}, errPartTo
	case len(t.Other) > 0 && t.Verb == appendTo:
		return Line{}, errPartAppend
	case len(t.Other) > 0 && t.Verb == header:
		return Line{}, errPartHeader
	case len(t.Other) > 0 && t.Verb == rewrite:
		return Line{}, errPartRewrite
	case len(t.Other) > 0 && t.Verb == slow:
		return Line{}, errPartSlow
	case len(t.Other) > 0 && t.Verb == extension:
		return Line{}, errPartRun
	case len(t.Other) > 0:
		return Line{}, errPart
	}
	text, with, err := t.values(o.regex)
	if err != nil {
		return Line{}, err
	}
	r := content.Rule{Host: func(string) bool { return true }, Action: t.Verb, Regex: o.regex, Pattern: text,
		Methods: o.methods, Statuses: o.statuses, Params: o.params, Asked: o.asked, Answered: o.answered}
	if !t.Global {
		r.Host = l.Pattern.Match
	}
	if path != "" {
		if r.Path, err = cleanPath(path); err != nil {
			return Line{}, err
		}
	}
	// A message is no part of the answer: status= says what it comes after.
	socket := len(o.statuses) == 0 || slices.ContainsFunc(o.statuses, func(s content.Range) bool { return s.From <= 101 && 101 <= s.To })
	if o.part == content.InMessage {
		switch {
		case t.Verb == fake:
			return Line{}, errFakeMessage
		case !socket:
			return Line{}, errMessageStatus
		}
	} else if r.OfAnswer() && (o.in == content.Upload || o.part == content.URL) {
		if len(o.statuses) == 0 {
			return Line{}, errStatusDown
		}
		return Line{}, errStatusUp
	}
	if edits(t.Verb) || t.By == fieldKey {
		r.Pattern = ""
		rules, warning, err := t.edit(r, o, text, with)
		if err != nil {
			return Line{}, err
		}
		l.Action = &Action{Global: t.Global, Apps: o.apps}
		for _, r := range rules {
			c, err := r.Compile()
			if err != nil {
				return Line{}, err
			}
			l.Action.Rules = append(l.Action.Rules, c)
		}
		switch {
		case warning != "":
			l.Warning = warning
		case l.Warning == "" && len(o.apps) > 0 && !t.Global:
			l.Warning = oneApp
		}
		return l, nil
	}
	switch t.Verb {
	case drop:
		r.Action = content.Block
	case replace, remove:
		r.Action, whole = content.Replace, false
	}
	in, part := o.in, o.part
	answers := false // only in because of status=
	switch {
	case !whole && r.Pattern == "":
		return Line{}, errNoText
	case t.Verb == replace && with == "":
		return Line{}, errTo
	case whole && (in != "" || part != "" || o.regex):
		return Line{}, errWholeOpt
	case part == content.URL && in == content.Download:
		return Line{}, errURLDown
	case len(r.Pattern) > maxText:
		return Line{}, fmt.Errorf("the text to look for is longer than %d characters", maxText)
	case len(with) > maxReplace:
		return Line{}, errTooLong
	}
	if whole {
		// Every request: its address always begins like this.
		r.Name = where
		r.Pattern, r.Regex, in, part = "^https?://", true, content.Upload, content.URL
		if r.OfAnswer() {
			r.Pattern, r.Regex, in, part = "", false, content.Download, content.Whole
			r.Where = part
		}
	} else if r.OfAnswer() && part != content.InMessage {
		answers, in = in == "", content.Download
	}
	if r.Action == content.Replace {
		r.Replace = with
		if part == "" {
			part = content.Body
		}
		if in == "" && part != content.URL {
			in = content.Download
		}
	}
	faked := ""
	if t.Verb == fake {
		if r.Fake, faked, err = o.fake.answer(with, whole); err != nil {
			return Line{}, err
		}
		in = content.Upload
	}
	c, err := r.Compile()
	if errors.Is(err, content.ErrEmptyMatch) {
		return Line{}, errEmpty
	} else if err != nil {
		return Line{}, fmt.Errorf("the regular expression: %w", err)
	}
	a := &Action{Global: t.Global, Apps: o.apps}
	l.Action = a
	for _, d := range []string{content.Upload, content.Download} {
		for _, w := range []string{content.URL, content.Headers, content.Body, content.InMessage, content.Whole} {
			if w == content.Whole && part != w || w == content.InMessage && (t.Verb == fake || !socket) {
				continue
			}
			if in != "" && in != d && !(answers && w == content.InMessage) || part != "" && part != w || w == content.URL && d == content.Download {
				continue
			}
			c := *c
			c.Direction, c.Where = d, w
			a.Rules = append(a.Rules, &c)
		}
	}
	switch {
	case t.Verb == fake:
		switch {
		case faked != "":
			l.Warning = faked
		case l.Warning != "":
		case len(o.apps) > 0 && !t.Global:
			l.Warning = oneApp
		case whole && r.Path == "" && !t.Global && !r.Limited():
			l.Warning = wholeFake
		}
	case l.Warning != "":
	case len(o.apps) > 0 && !t.Global:
		l.Warning = oneApp
	case whole && t.Verb == drop && r.Path == "" && !t.Global && !r.Limited():
		l.Warning = wholeSite
	}
	return l, nil
}
