// Package rules checks a policy's rule text for the apps' rule editors:
// it splits every line into coloured parts, says what is wrong with a
// line using the same parsers the device uses when the policy is saved
// (config.ParseApp, the router's match format, config.ParsePrefix), and
// suggests how to go on at the cursor.
//
// The text is the apps' format (PolicyRules in the Mac app):
//
//	app:/Applications/Safari.app   an app the policy covers
//	!app:name:softwareupdated      an app it leaves out
//	example.com                    a site (the router's domain rules)
//	asn:13335                      a network number
//	cidr:203.0.113.0/24            an address range (a bare address works too)
//	!203.0.113.9                   an address left out (a range works too)
//	app[tag=web;route=false]:/Applications/Safari.app
//	                               an app with a name, only named here
//	app[tag=web]:example.com       a site, for the apps with that name only
//	app:(name:curl):example.com    a site, for the app in brackets only
//	# a comment
//
// Positions are counted in UTF-16 code units, as Swift's NSString,
// Kotlin's and C#'s strings count them, so the apps can use them as they
// are.
package rules

import (
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/match"
)

// Part kinds, for colours.
const (
	Comment  = "comment"  // # ...
	Keyword  = "keyword"  // app: folder: asn: drop: if: ...
	Negate   = "negate"   // the ! of !app: or of an exclusion
	Operator = "operator" // = . ~ and the punctuation of if: rules
	Wildcard = "wildcard" // * ** ? [a-z]
	Regex    = "regex"    // /.../ or re:...
	Number   = "number"   // a network number, an address range, a process id
	Path     = "path"     // a file or folder
	Name     = "name"     // a program's name or bundle id
	Domain   = "domain"   // a site
)

// Line kinds.
const (
	Blank   = "blank"
	App     = "app"     // app:
	LeftOut = "leftout" // !app:
	Site    = "site"
	ASN     = "asn"
	Address = "address"
	Note    = "comment"
)

// Modes: which lines belong in the text.
const (
	ModeAny   = ""
	ModeApps  = "apps"  // only app: and !app: lines (the Apps box)
	ModeSites = "sites" // sites, networks, addresses (the Sites box)
)

// Part is a coloured stretch of a line.
type Part struct {
	Start int    `json:"start"`
	Len   int    `json:"len"`
	Kind  string `json:"kind"`
}

// Line is one line's parts and problems.
type Line struct {
	Line  int    `json:"line"` // from 1
	Kind  string `json:"kind"`
	Parts []Part `json:"parts"`
	// Error: the line would be refused when the policy is saved.
	Error string `json:"error,omitempty"`
	// Warning: the line works but likely not as meant.
	Warning string `json:"warning,omitempty"`
	// Mark is the stretch of the line an error or warning is about
	// (the rule without leading spaces and comment).
	Mark *Part `json:"mark,omitempty"`
}

// Item is one suggestion.
type Item struct {
	Text   string `json:"text"`             // what replaces Start..End
	Detail string `json:"detail,omitempty"` // a few words on what it means
	Kind   string `json:"kind"`             // keyword | value | recent | path | name
}

// Completion is what can go at the cursor: Items replace the text from
// Start to End (offsets into the whole text).
type Completion struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Items []Item `json:"items"`
}

// Result is the answer for a whole text.
type Result struct {
	Lines      []Line      `json:"lines"`
	Errors     int         `json:"errors"`
	Warnings   int         `json:"warnings"`
	Completion *Completion `json:"completion,omitempty"`
}

// Recent is what the device saw lately, offered as suggestions.
type Recent struct {
	Names []string // site names, newest first
	Apps  []string // programs' paths, newest first
	IDs   []string // bundle or package ids
}

// Options for Check.
type Options struct {
	Mode string
	// Cursor is where the insertion point is (UTF-16 offset into the
	// text), or -1 for no suggestions.
	Cursor int
	Recent Recent
	// Stat: warn about app paths that are not on this device (desktop
	// systems, where the paths are this device's files).
	Stat bool
	// Apps is the Apps box's text, when Text is the Sites box's: where
	// the tags of app[tag=...] lines come from. nil: not known, and
	// unknown tags are not reported.
	Apps *string
}

// isAppLine: the line is about an app itself, not a site for one app.
func isAppLine(t, mode string) bool {
	lo := strings.ToLower(t)
	if strings.HasPrefix(lo, "!app:") || strings.HasPrefix(lo, "!app[") {
		return mode != ModeSites || !config.IsAppSite(t)
	}
	switch {
	case !strings.HasPrefix(lo, "app:") && !strings.HasPrefix(lo, "app["):
		return false
	case mode == ModeApps:
		return true
	case mode == ModeSites:
		return !config.IsAppSite(t)
	}
	return config.AppText(t)
}

// tags reads the tags of the app lines in text: for each, whether the
// policy takes one of its apps whole (no route=false).
func tags(text, mode string) (map[string]bool, []string) {
	out := map[string]bool{}
	var order []string
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if len(t) < 4 || t[0] == '!' || !isAppLine(t, mode) || t[3] != '[' {
			continue
		}
		if r, err := config.ParseApp(t[3:]); err == nil && r.Tag != "" {
			if _, ok := out[r.Tag]; !ok {
				order = append(order, r.Tag)
			}
			out[r.Tag] = out[r.Tag] || !r.Limited
		}
	}
	return out, order
}

// known are the tags site lines can use, or nil when not known.
func (o Options) known(text string) (map[string]bool, []string) {
	switch {
	case o.Mode == ModeSites && o.Apps != nil:
		return tags(*o.Apps, ModeApps)
	case o.Mode == ModeSites:
		return nil, nil
	}
	return tags(text, o.Mode)
}

// Check reads the text.
func Check(text string, o Options) Result {
	raw := strings.Split(text, "\n")
	res := Result{Lines: make([]Line, len(raw))}
	var sites []string // site lines, for match.Compile (if: rules span lines)
	var siteLine []int // their line index
	seen := map[string]int{}
	dupOf := map[int]int{} // line index -> the line it repeats
	known, _ := o.known(text)
	var plain []int     // lines that can route for every app of the policy
	whole := []int(nil) // sites for an app the policy takes whole
	for i, l := range raw {
		l = strings.TrimSuffix(l, "\r")
		ln := Line{Line: i + 1, Parts: []Part{}}
		lead := len(l) - len(strings.TrimLeft(l, " \t"))
		t := strings.TrimSpace(l)
		lo := strings.ToLower(t)
		isApp := isAppLine(t, o.Mode)
		rule := ruleSpan(l, lead, t, isApp)
		note := "" // the device does not do all the rule says
		switch {
		case t == "":
			ln.Kind = Blank
		case strings.HasPrefix(t, "#"):
			ln.Kind = Note
			ln.Parts = append(ln.Parts, part(l, lead, len(l), Comment))
		case isApp:
			ln.Kind = App
			at := lead
			if t[0] == '!' {
				ln.Kind = LeftOut
				ln.Parts = append(ln.Parts, part(l, at, at+1, Negate))
				at++
			}
			rule := "" // as config.ParseApp reads it
			if l[at+3] == '[' {
				at += 3
				rule = strings.TrimSpace(l[at:])
				n := config.OptionsEnd(rule)
				if n == 0 {
					n = len(rule)
				}
				ln.Parts = append(ln.Parts, part(l, at-3, at, Keyword))
				ln.Parts = append(ln.Parts, optionParts(l, at, at+n)...)
				at += n
			} else {
				ln.Parts = append(ln.Parts, part(l, at, at+4, Keyword))
				at += 4
				rule = strings.TrimSpace(l[at:])
			}
			val := strings.TrimSpace(l[at:])
			ln.Parts = append(ln.Parts, appParts(l, at+len(l[at:])-len(strings.TrimLeft(l[at:], " \t")), val)...)
			_, siteErr := config.AppSiteRule(t)
			if ln.Kind == LeftOut && t[4] == '[' {
				ln.Error = "an app the policy leaves out takes no options"
			} else if o.Mode == ModeApps && config.IsAppSite(t) && strings.HasPrefix(lo, "app:") && siteErr == nil {
				ln.Error = "a site for one app goes in the Sites box"
			} else if val == "" && (rule == "" || config.OptionsEnd(rule) > 0) {
				ln.Error = "write an app after " + l[lead:at] + ", such as " + l[lead:at] + "/Applications/Safari.app"
			} else if r, err := config.ParseApp(rule); err != nil {
				ln.Error = trimRule(err.Error())
			} else if o.Stat && (r.Kind == config.AppPath || r.Kind == config.AppExact || r.Kind == config.AppFolder) && !r.Glob && local(r.Val, runtime.GOOS) {
				if _, err := os.Stat(r.Val); err != nil {
					ln.Warning = r.Val + " is not on this device"
				}
			}
			if o.Mode == ModeSites && ln.Error == "" {
				ln.Warning = "app lines go in the Apps box"
			}
		case config.IsAppSite(t):
			ln.Kind = Site
			s, err := config.ParseAppSite(t)
			ln.Parts = append(ln.Parts, appSiteParts(l, lead)...)
			switch {
			case err != nil:
				ln.Error = trimRule(err.Error())
			case s.ASN != 0:
				ln.Kind = ASN
			case s.CIDR != "":
				ln.Kind = Address
			}
			if err == nil {
				note = dropNote(s.Domain)
				if p, err := match.Parse(s.Domain); err == nil && p.Mistake() != "" {
					note = p.Mistake()
				} else if note == "" && err == nil && p.Opts.BlockDNS {
					note = "blockdns=1 for one app: a lookup is refused only when this device can tell that the app asked, which many systems do not say"
				}
			}
			if err == nil && s.Tag != "" && known != nil {
				if takes, ok := known[s.Tag]; !ok {
					ln.Error = config.UnknownTag(s.Tag).Error()
				} else if takes && !strings.HasPrefix(s.Domain, "!") && !isDrop(s.Domain) {
					whole = append(whole, i)
				}
			}
		case hasFold(lo, "asn:"):
			ln.Kind = ASN
			ln.Parts = append(ln.Parts, numberLine(l, lead, 4)...)
			n := strings.ToUpper(strings.TrimSpace(match.StripComment(t[4:])))
			n = strings.TrimPrefix(n, "AS")
			if v, err := strconv.Atoi(n); err != nil || v <= 0 {
				ln.Error = "a network number, such as asn:13335"
			}
		case hasFold(lo, "cidr:") || hasFold(lo, "ip:"):
			ln.Kind = Address
			k := strings.IndexByte(t, ':') + 1
			ln.Parts = append(ln.Parts, numberLine(l, lead, k)...)
			if _, err := config.ParsePrefix(match.StripComment(t[k:])); err != nil {
				ln.Error = "an address or range, such as " + t[:k] + "203.0.113.0/24"
			}
		case isAddress(match.StripComment(t)):
			ln.Kind = Address
			ln.Parts = append(ln.Parts, numberLine(l, lead, 0)...)
		case isExcludedAddress(t):
			ln.Kind = Address
			ln.Parts = append(ln.Parts, excludedParts(l, lead)...)
			if _, _, err := config.ExcludedAddress(t); err != nil {
				ln.Error = "an address or range after the !, such as !203.0.113.0/24"
			}
		default:
			ln.Kind = Site
			ln.Parts = append(ln.Parts, siteParts(l, lead)...)
			sites = append(sites, t)
			siteLine = append(siteLine, i)
			note = dropNote(t)
			if !isRegex(t) && (strings.Contains(t, "://") || strings.Contains(match.StripComment(t), "/") && !match.IsRoute(t)) {
				if p, err := match.Parse(t); err == nil && !p.Negate && p.Kind == match.Suffix {
					ln.Warning = "only the site's name counts: " + p.Value
				}
			}
		}
		if (ln.Kind == Site || ln.Kind == ASN || ln.Kind == Address) && !config.IsAppSite(t) && t[0] != '!' && !isDrop(t) {
			plain = append(plain, i)
		}
		if ln.Kind != Blank && ln.Kind != Note {
			if o.Mode == ModeApps && ln.Kind != App && ln.Kind != LeftOut {
				ln.Error = "start an app line with app: (or !app: to leave the app out); sites go in the Sites box"
			}
			key := strings.ToLower(match.StripComment(t))
			if j, ok := seen[key]; ok && ln.Warning == "" {
				dupOf[i] = j
				ln.Warning = "the same rule as line " + strconv.Itoa(j+1)
			} else if !ok {
				seen[key] = i
				if note != "" {
					ln.Warning = note
				}
			}
		}
		ln.Mark = rule
		res.Lines[i] = ln
	}
	set, errs := match.Compile(sites)
	if len(errs) > 0 {
		for _, e := range errs {
			if e.Index >= 0 && e.Index < len(siteLine) && res.Lines[siteLine[e.Index]].Error == "" {
				res.Lines[siteLine[e.Index]].Error = e.Error
			}
		}
	}
	// Rules over several lines: their lines are no rules of their own,
	// so a repeated one ("else:drop:(") says nothing.
	inRule, blocks := map[int]bool{}, map[int]bool{}
	groups := match.Group(sites)
	linesOf := func(g match.Logical) []int {
		return siteLine[g.First : g.First+strings.Count(g.Text, "\n")+1]
	}
	for _, g := range groups {
		if lines := linesOf(g); len(lines) > 1 {
			drop := isDrop(g.Text)
			for _, i := range lines {
				inRule[i], blocks[i] = true, drop
			}
		}
	}
	for i, j := range dupOf {
		if inRule[i] || inRule[j] {
			res.Lines[i].Warning = ""
		}
	}
	for _, g := range groups {
		if strings.ContainsAny(g.Text, "*?") && !spans(g.Text) {
			if p, err := match.Parse(g.Text); err == nil && p.Mistake() != "" {
				res.Lines[siteLine[g.First]].Warning = p.Mistake()
			}
		}
		if lines := linesOf(g); len(lines) > 1 {
			drop := isDrop(g.Text)
			// Lines for addresses and apps are kept apart from the sites.
			for i := lines[0]; drop && i < lines[len(lines)-1]; i++ {
				if ln := &res.Lines[i]; ln.Kind != Blank && ln.Kind != Note && !inRule[i] {
					ln.Error = "this line cannot stand inside another rule: write it above or below"
				}
			}
			if note := dropNote(g.Text); note != "" && res.Lines[lines[0]].Warning == "" {
				res.Lines[lines[0]].Warning = note
			}
		}
	}
	for _, st := range set.Steps {
		if st.Route == nil {
			continue
		}
		lines := siteLine[st.Line:]
		if g := st.Route.Glued; g != "" {
			res.Lines[lines[0]].Warning = g
		}
		for _, b := range st.Route.Branches() {
			if note := optsNote(b.Opts); note != "" && res.Lines[lines[0]].Warning == "" {
				res.Lines[lines[0]].Warning = note
			}
		}
	}
	if !slices.ContainsFunc(plain, func(i int) bool { return !blocks[i] }) {
		for _, i := range whole {
			if ln := &res.Lines[i]; ln.Warning == "" {
				ln.Warning = "the Apps box takes this app whole already; write route=false there to route only its sites"
			}
		}
	}
	for i := range res.Lines {
		switch {
		case res.Lines[i].Error != "":
			res.Lines[i].Warning = ""
			res.Errors++
		case res.Lines[i].Warning != "":
			res.Warnings++
		default:
			res.Lines[i].Mark = nil
		}
	}
	if o.Cursor >= 0 {
		res.Completion = complete(text, o)
	}
	return res
}

// dropNote says what a drop rule written for a router does not do on this
// device (see decide), or "".
func dropNote(rule string) string {
	if !isDrop(rule) {
		return ""
	}
	p, err := match.Parse(rule)
	if err != nil {
		return ""
	}
	return optsNote(p.Opts)
}

// optsNote says which of a rule's options this device does not apply, or "".
func optsNote(o match.Opts) string {
	if slices.ContainsFunc(o.Share, func(v string) bool { return v != match.ShareGlobal }) {
		return "share= with a device or a group works on routers only: this device applies the rule without it"
	}
	return ""
}

// isDrop: a rule that refuses what it matches (not dropbox.com).
func isDrop(rule string) bool {
	lo := strings.ToLower(rule)
	return strings.HasPrefix(lo, "drop:") || strings.HasPrefix(lo, "drop[")
}

// ruleSpan is the line's rule without spaces and comment.
func ruleSpan(l string, lead int, t string, app bool) *Part {
	if t == "" {
		return nil
	}
	r := t
	if !app {
		r = match.StripComment(t)
	}
	if r == "" {
		r = t
	}
	p := part(l, lead, lead+len(r), "")
	return &p
}

func trimRule(s string) string {
	// "app rule \"x\": what" -> "what": the editor shows it on the line.
	if strings.HasPrefix(s, "app rule \"") {
		if i := strings.Index(s, "\": "); i > 0 {
			return s[i+3:]
		}
	}
	return s
}

func hasFold(lo, p string) bool { return strings.HasPrefix(lo, p) }

func isRegex(t string) bool {
	t = strings.TrimPrefix(t, "!")
	return strings.HasPrefix(t, "/") || strings.HasPrefix(strings.ToLower(t), "re:")
}

func isAddress(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || !strings.ContainsAny(s, ".:") {
		return false
	}
	_, err := config.ParsePrefix(s)
	return err == nil
}

// isExcludedAddress: !address, !range, !cidr:... or !ip:...
func isExcludedAddress(t string) bool {
	_, ok, _ := config.ExcludedAddress(t)
	return ok
}

// excludedParts colours the exclusion of an address at byte at of l.
func excludedParts(l string, at int) []Part {
	out := []Part{part(l, at, at+1, Negate)}
	at++
	for at < len(l) && (l[at] == ' ' || l[at] == '\t') {
		at++
	}
	k := 0
	for _, w := range []string{"cidr:", "ip:"} {
		if hasFold(strings.ToLower(l[at:]), w) {
			k = len(w)
		}
	}
	return append(out, numberLine(l, at, k)...)
}

// part makes a Part from byte offsets of l.
func part(l string, from, to int, kind string) Part {
	if from < 0 {
		from = 0
	}
	if to > len(l) {
		to = len(l)
	}
	if to < from {
		to = from
	}
	s := u16(l[:from])
	return Part{Start: s, Len: u16(l[from:to]), Kind: kind}
}

func u16(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// numberLine: keyword (k bytes), number, comment.
func numberLine(l string, lead, k int) []Part {
	var out []Part
	if k > 0 {
		out = append(out, part(l, lead, lead+k, Keyword))
	}
	rest := l[lead+k:]
	if i := strings.Index(rest, " #"); i >= 0 {
		out = append(out, part(l, lead+k, lead+k+i, Number), part(l, lead+k+i, len(l), Comment))
	} else {
		out = append(out, part(l, lead+k, len(l), Number))
	}
	return out
}

// optionParts colours the options [name=value;...]: in l[from:to].
func optionParts(l string, from, to int) []Part {
	var out []Part
	start, kind := from, Keyword
	flush := func(i int) {
		if i > start {
			out = append(out, part(l, start, i, kind))
		}
		start = i
	}
	for i := from; i < to; i++ {
		switch l[i] {
		case '[', ']', ';', ',', ':':
			flush(i)
			kind = Operator
			start = i
			flush(i + 1)
			kind = Keyword
		case '=':
			flush(i + 1)
			kind = Name
		}
	}
	flush(to)
	return out
}

// appSiteParts colours a site line for one app.
func appSiteParts(l string, lead int) []Part {
	var out []Part
	if l[lead] == '!' {
		out = append(out, part(l, lead, lead+1, Negate))
		lead++
	}
	at, err := config.AppSiteRule(l[lead:])
	at += lead
	if err != nil {
		at = len(l)
	}
	out = append(out, part(l, lead, lead+3, Keyword))
	if l[lead+3] == '[' {
		out = append(out, optionParts(l, lead+3, at)...)
	} else {
		open := lead + strings.IndexByte(l[lead:], '(')
		end := at
		if err == nil {
			end = at - 2
		}
		out = append(out, part(l, lead+3, open+1, Operator))
		in := l[open+1 : end]
		from := open + 1 + len(in) - len(strings.TrimLeft(in, " \t"))
		out = append(out, appParts(l, from, strings.TrimSpace(in))...)
		if err == nil {
			out = append(out, part(l, end, at, Operator))
		}
	}
	if err != nil {
		return out
	}
	for at < len(l) && (l[at] == ' ' || l[at] == '\t') {
		at++
	}
	rule := l[at:]
	if isAddress(match.StripComment(rule)) {
		return append(out, numberLine(l, at, 0)...)
	}
	if isExcludedAddress(rule) {
		return append(out, excludedParts(l, at)...)
	}
	return append(out, siteParts(l, at)...)
}

var appKinds = []string{"folder:", "exact:", "where:", "name:", "id:", "pid:", "path:"}

// appParts colours an app rule starting at byte at of l.
func appParts(l string, at int, val string) []Part {
	var out []Part
	end := at + len(val)
	if len(val) >= 9 && strings.EqualFold(val[:9], "children:") {
		out = append(out, part(l, at, at+9, Keyword))
		at += 9
		for at < end && (l[at] == ' ' || l[at] == '\t') {
			at++
		}
	}
	v := strings.ToLower(l[at:end])
	kind := ""
	for _, k := range appKinds {
		if strings.HasPrefix(v, k) {
			kind = k
			out = append(out, part(l, at, at+len(k), Keyword))
			at += len(k)
			for at < end && (l[at] == ' ' || l[at] == '\t') {
				at++
			}
			break
		}
	}
	rest := l[at:end]
	switch {
	case kind == "pid:":
		out = append(out, part(l, at, end, Number))
	case kind == "where:":
		lo := strings.ToLower(rest)
		switch {
		case strings.HasPrefix(lo, "re:"):
			out = append(out, part(l, at, at+3, Keyword), part(l, at+3, end, Regex))
		case strings.HasPrefix(rest, "~"):
			out = append(out, part(l, at, at+1, Operator), part(l, at+1, end, Path))
		default:
			out = append(out, globParts(l, at, end, Path)...)
		}
	case kind == "name:" || kind == "id:" || kind == "" && !looksLikePath(rest):
		out = append(out, textParts(l, at, end, Name)...)
	default:
		out = append(out, globParts(l, at, end, Path)...)
	}
	return out
}

// looksLikePath: a full path (Unix, Windows drive or share) or ~/.
func looksLikePath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

// globParts colours * ** ? and [..] in l[from:to] as wildcards.
func globParts(l string, from, to int, kind string) []Part {
	var out []Part
	start := from
	flush := func(i int) {
		if i > start {
			out = append(out, part(l, start, i, kind))
		}
	}
	for i := from; i < to; {
		c := l[i]
		switch {
		case c == '*' || c == '?':
			flush(i)
			j := i + 1
			if c == '*' && j < to && l[j] == '*' {
				j++
			}
			out = append(out, part(l, i, j, Wildcard))
			i, start = j, j
		case c == '[':
			k := strings.IndexByte(l[i:to], ']')
			if k < 0 {
				i++
				continue
			}
			flush(i)
			out = append(out, part(l, i, i+k+1, Wildcard))
			i = i + k + 1
			start = i
		default:
			_, n := utf8.DecodeRuneInString(l[i:])
			i += n
		}
	}
	flush(to)
	return out
}

// textParts colours a rule in the text rule format (names): =x, ~x,
// /re/, re:x, or a pattern with wildcards.
func textParts(l string, from, to int, kind string) []Part {
	if from >= to {
		return nil
	}
	t := l[from:to]
	switch {
	case strings.HasPrefix(t, "/") || strings.HasPrefix(strings.ToLower(t), "re:"):
		if t[0] == '/' {
			return []Part{part(l, from, to, Regex)}
		}
		return []Part{part(l, from, from+3, Keyword), part(l, from+3, to, Regex)}
	case t[0] == '~' || t[0] == '=' || t[0] == '.':
		return append([]Part{part(l, from, from+1, Operator)}, globParts(l, from+1, to, kind)...)
	}
	return globParts(l, from, to, kind)
}

var routeWords = []string{"route:", "if:", "then:", "else:", "finally:", "and:", "or:", "not:", "drop:"}

// siteParts colours a site line in the router's rule format.
func siteParts(l string, lead int) []Part {
	var out []Part
	end := len(l)
	if i := strings.Index(l[lead:], " #"); i >= 0 {
		out = append(out, part(l, lead+i, end, Comment))
		end = lead + i
	}
	var body []Part
	at := lead
	if at < end && l[at] == '!' {
		body = append(body, part(l, at, at+1, Negate))
		at++
	}
	if match.IsRoute(l[at:end]) || match.IsDropExpr(l[at:end]) || strings.ContainsAny(l[at:end], "();") && strings.Contains(strings.ToLower(l[at:end]), ":") {
		body = append(body, routeParts(l, at, end)...)
		return append(body, out...)
	}
	for _, p := range []string{"session", "drop"} {
		lo := strings.ToLower(l[at:end])
		if strings.HasPrefix(lo, p) {
			k := len(p)
			if k < len(lo) && lo[k] == '[' {
				if j := strings.IndexByte(lo[k:], ']'); j >= 0 {
					k += j + 1
				}
			}
			if k < len(lo) && lo[k] == ':' {
				body = append(body, part(l, at, at+k+1, Keyword))
				at += k + 1
			}
		}
	}
	lo := strings.ToLower(l[at:end])
	for _, p := range []string{"asn:", "cidr:", "ip:"} {
		if strings.HasPrefix(lo, p) {
			body = append(body, part(l, at, at+len(p), Keyword), part(l, at+len(p), end, Number))
			return append(body, out...)
		}
	}
	body = append(body, textParts(l, at, end, Domain)...)
	return append(body, out...)
}

// routeParts colours if:/route: rules: keywords, punctuation, names.
func routeParts(l string, from, to int) []Part {
	var out []Part
	start := from
	flush := func(i int) {
		if i > start {
			out = append(out, textParts(l, start, i, Domain)...)
		}
	}
	for i := from; i < to; {
		c := l[i]
		if c == '(' || c == ')' || c == ';' || c == ',' {
			flush(i)
			out = append(out, part(l, i, i+1, Operator))
			i++
			start = i
			continue
		}
		matched := false
		if i == from || strings.ContainsRune(" (;,:", rune(l[i-1])) {
			lo := strings.ToLower(l[i:to])
			for _, w := range routeWords {
				k := strings.TrimSuffix(w, ":")
				if strings.HasPrefix(lo, k) {
					j := len(k)
					if j < len(lo) && lo[j] == '[' {
						if e := strings.IndexByte(lo[j:], ']'); e >= 0 {
							j += e + 1
						}
					}
					if j < len(lo) && lo[j] == ':' {
						flush(i)
						out = append(out, part(l, i, i+j+1, Keyword))
						i += j + 1
						start = i
						matched = true
						break
					}
				}
			}
		}
		if !matched {
			i++
		}
	}
	flush(to)
	return out
}

// ---- suggestions ----

var startApps = []Item{
	{Text: "app:", Detail: "an app this policy covers", Kind: "keyword"},
	{Text: "!app:", Detail: "an app this policy leaves out", Kind: "keyword"},
	{Text: "app[tag=", Detail: "an app with a name for site lines", Kind: "keyword"},
}

// startAppSites are the beginnings of a site line for one app.
var startAppSites = []Item{
	{Text: "app[tag=", Detail: "only for the apps with this tag", Kind: "keyword"},
	{Text: "app:(", Detail: "only for one app, such as app:(name:curl):example.com", Kind: "keyword"},
}

var startSites = []Item{
	{Text: "asn:", Detail: "a network by its number, such as asn:13335", Kind: "keyword"},
	{Text: "cidr:", Detail: "an address range, such as cidr:203.0.113.0/24", Kind: "keyword"},
	{Text: "**.", Detail: "every site under a name", Kind: "keyword"},
	{Text: "=", Detail: "exactly this name, not its subdomains", Kind: "keyword"},
	{Text: "~", Detail: "every name that contains a word", Kind: "keyword"},
	{Text: "re:", Detail: "a regular expression", Kind: "keyword"},
	{Text: "!", Detail: "leave out what the rule matches", Kind: "keyword"},
	{Text: "drop:", Detail: "block what the rule matches", Kind: "keyword"},
	{Text: "drop[", Detail: "block with options, such as type=pretend", Kind: "keyword"},
	{Text: "drop[blockDNS=true]:", Detail: "block a site and the lookups of its name", Kind: "keyword"},
	{Text: "if:", Detail: "a rule that depends on which sites are open", Kind: "keyword"},
	{Text: "route:", Detail: "route what and:( ), or:( ) and not: describe", Kind: "keyword"},
	{Text: "route[", Detail: "route with options, such as ttl=10m", Kind: "keyword"},
	{Text: "session:", Detail: "route only for the device that looked the name up", Kind: "keyword"},
	{Text: "session[", Detail: "a session with options, such as ttl=10m", Kind: "keyword"},
}

var kindItems = []Item{
	{Text: "folder:", Detail: "every program inside a folder", Kind: "keyword"},
	{Text: "exact:", Detail: "that file only", Kind: "keyword"},
	{Text: "where:", Detail: "a pattern over the whole path", Kind: "keyword"},
	{Text: "name:", Detail: "the program's file name, in any folder", Kind: "keyword"},
	{Text: "id:", Detail: "the app's bundle or package id", Kind: "keyword"},
	{Text: "pid:", Detail: "one running process, by its id", Kind: "keyword"},
	{Text: "children:", Detail: "also the programs it starts", Kind: "keyword"},
}

// How an if: or route: rule goes on.
var (
	thenItem = Item{Text: "then:", Detail: "while one of the if: sites is open", Kind: "keyword"}
	elseItem = Item{Text: "else:", Detail: "while none is", Kind: "keyword"}
	lastItem = Item{Text: "finally:", Detail: "either way", Kind: "keyword"}

	actionItems = []Item{
		{Text: "route:", Detail: "route these sites", Kind: "keyword"},
		{Text: "drop:", Detail: "block these sites", Kind: "keyword"},
		{Text: "route[", Detail: "route with options, such as ttl=10m", Kind: "keyword"},
		{Text: "drop[", Detail: "block with options, such as type=pretend", Kind: "keyword"},
		{Text: "drop[blockDNS=true]:", Detail: "block these sites and the lookups of their names", Kind: "keyword"},
	}
	exprItems = []Item{
		{Text: "or:(", Detail: "any of the sites, with commas between them", Kind: "keyword"},
		{Text: "and:(", Detail: "all of them hold", Kind: "keyword"},
		{Text: "not:", Detail: "the site is not it", Kind: "keyword"},
	}
)

// ruleItems are the words that can follow at the end of before, the part
// of an if:, route: or drop: rule in front of the word being typed. names says
// that a site can follow.
func ruleItems(before string) (items []Item, names bool) {
	b := strings.NewReplacer(" ", "", "\t", "").Replace(strings.ToLower(before))
	next := strings.HasSuffix(b, ";") || strings.HasSuffix(b, "\n") // a part can start here
	has := func(w string) bool { return strings.Contains(b, ";"+w) || strings.Contains(b, "\n"+w) }
	b = strings.TrimSpace(b)
	for _, w := range []string{"then:", "else:", "finally:"} {
		if strings.HasSuffix(b, w) {
			return actionItems, false
		}
	}
	switch {
	case strings.HasSuffix(b, "and:") || strings.HasSuffix(b, "or:"):
		return []Item{{Text: "(", Detail: "the sites, with commas between them", Kind: "keyword"}}, false
	case strings.HasSuffix(b, ":") || strings.HasSuffix(b, "(") || strings.HasSuffix(b, ","):
		return exprItems, true
	case !next || !strings.HasPrefix(b, "if:"):
		return nil, false
	case !has("then:"):
		return []Item{thenItem}, false
	case has("finally:"):
		return nil, false
	case has("else:"):
		return []Item{lastItem}, false
	}
	return []Item{elseItem, lastItem}, false
}

// spans reports whether a rule can go on over lines.
func spans(rule string) bool { return match.IsRoute(rule) || match.IsDropExpr(rule) }

// openRule returns the if:, route: or drop: rule that the line before the last
// one of lines belongs to, and whether the last line is surely part of it.
func openRule(lines []string) (rule string, within bool) {
	n := len(lines) - 1
	if n == 0 || !slices.ContainsFunc(lines[:n], spans) {
		return "", false
	}
	// Any text on the last line: Group ends a rule at a blank one.
	g := match.Group(append(slices.Clone(lines[:n]), "x"))
	last := g[len(g)-1]
	if last.First < n {
		return strings.TrimSuffix(last.Text, "x"), spans(last.Text)
	}
	if prev := g[len(g)-2]; match.IsRoute(prev.Text) {
		return prev.Text + "\n", false
	}
	return "", false
}

const maxItems = 50

func complete(text string, o Options) *Completion {
	// The cursor's byte offset, its line and the line's text before it.
	cur := byteAt(text, o.Cursor)
	ls := strings.LastIndexByte(text[:cur], '\n') + 1
	before := text[ls:cur]
	lead := len(before) - len(strings.TrimLeft(before, " \t"))
	p := before[lead:]
	lo := lowerASCII(p) // as long as p: offsets fit both
	c := &Completion{End: o.Cursor, Items: []Item{}}
	from := func(b int) { c.Start = u16(text[:ls+lead+b]) }
	add := func(items []Item, typed string) {
		for _, it := range items {
			if strings.HasPrefix(strings.ToLower(it.Text), strings.ToLower(typed)) && !strings.EqualFold(it.Text, typed) {
				c.Items = append(c.Items, it)
			}
		}
	}
	recent := func(list []string, typed, kind, detail string) {
		typed = strings.ToLower(typed)
		var first, more []Item
		for _, s := range list {
			ls := strings.ToLower(s)
			if ls == typed {
				continue
			}
			it := Item{Text: s, Detail: detail, Kind: kind}
			switch {
			case strings.HasPrefix(ls, typed):
				first = append(first, it)
			case typed != "" && strings.Contains(ls, typed):
				more = append(more, it)
			}
		}
		c.Items = append(c.Items, append(first, more...)...)
	}
	// app completes an app rule that starts at byte at of p.
	app := func(at int) *Completion {
		rest := lo[at:]
		if strings.HasPrefix(rest, "children:") {
			at += 9
			rest = rest[9:]
		}
		for _, k := range appKinds {
			if strings.HasPrefix(rest, k) {
				at += len(k)
				typed := p[at:]
				from(at)
				switch k {
				case "name:":
					recent(names(o.Recent.Apps), typed, "recent", "a program seen lately")
				case "id:":
					recent(o.Recent.IDs, typed, "recent", "an app seen lately")
				case "folder:":
					recent(folders(o.Recent.Apps), typed, "recent", "the folder of a program seen lately")
				case "exact:", "path:", "where:":
					recent(o.Recent.Apps, typed, "recent", "a program seen lately")
				}
				return trim(c)
			}
		}
		typed := p[at:]
		from(at)
		add(kindItems, typed)
		if !strings.HasPrefix(typed, "/") {
			recent(names(o.Recent.Apps), typed, "recent", "a program seen lately")
		}
		recent(bundles(o.Recent.Apps), typed, "recent", "an app seen lately")
		return trim(c)
	}
	// base is where the site rule starts: after the app of a line for
	// one app.
	base := 0
	switch {
	case strings.HasPrefix(lo, "#"):
		return nil
	case strings.HasPrefix(lo, "!app:"):
		return app(5)
	case strings.HasPrefix(lo, "app["):
		end := config.OptionsEnd(p[3:])
		if end == 0 {
			// Within the options.
			if strings.Contains(p, "]") {
				return nil
			}
			at := strings.LastIndexAny(p, "[;,") + 1
			for at < len(p) && p[at] == ' ' {
				at++
			}
			typed := p[at:]
			k, v, value := strings.Cut(typed, "=")
			if !value {
				from(at)
				add([]Item{{Text: "tag=", Detail: "a name for the app", Kind: "keyword"}}, typed)
				if o.Mode != ModeSites {
					add([]Item{{Text: "route=", Detail: "false: route only the sites listed for it", Kind: "keyword"}}, typed)
				}
				return trim(c)
			}
			from(at + len(k) + 1)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "route":
				add([]Item{
					{Text: "false]:", Detail: "only named: site lines say what is routed", Kind: "keyword"},
					{Text: "true]:", Detail: "a plain app line (the default)", Kind: "keyword"},
				}, v)
			case "tag":
				_, order := o.known(text)
				for _, t := range order {
					if o.Mode == ModeSites || o.Mode == ModeAny {
						add([]Item{{Text: t + "]:", Detail: "a tag of the policy's apps", Kind: "name"}}, v)
					} else if !strings.EqualFold(t, strings.TrimSpace(v)) {
						add([]Item{{Text: t, Detail: "a tag in use: its apps are a group", Kind: "name"}}, v)
					}
				}
				if v != "" && o.Mode != ModeSites && !strings.Contains(lo, "route") {
					add([]Item{{Text: v + ";route=false]:", Detail: "route only the sites listed for it", Kind: "keyword"},
						{Text: v + "]:", Detail: "also route the app as a plain app line", Kind: "keyword"}}, v)
				}
			}
			return trim(c)
		}
		if isAppLine(p, o.Mode) {
			return app(3 + end)
		}
		base = 3 + end
	case strings.HasPrefix(lo, "app:"):
		if o.Mode == ModeApps || !config.IsAppSite(p) {
			if o.Mode == ModeSites {
				from(0)
				add(startAppSites, p)
				return trim(c)
			}
			return app(4)
		}
		n, err := config.AppSiteRule(p)
		if err != nil {
			if i := strings.IndexByte(p, '('); !strings.HasSuffix(p, ")") {
				return app(i + 1)
			}
			return nil
		}
		base = n
	}
	if strings.HasPrefix(lo[base:], "asn:") || strings.HasPrefix(lo[base:], "cidr:") || strings.HasPrefix(lo[base:], "ip:") {
		return nil
	}
	if o.Mode == ModeApps {
		from(0)
		add(startApps, p)
		return trim(c)
	}
	if at, w, ok := optionStart(p, base); ok {
		before := p[base : at-1-len(w)]
		if above, within := openRule(strings.Split(text[:cur], "\n")); base == 0 && (within || strings.HasSuffix(strings.TrimSpace(above), ":")) {
			before = above + before
		}
		after, _, _ := strings.Cut(text[cur:], "\n")
		items, n := optionItems(w, before, p[at:], after, base > 0)
		from(at + n)
		add(items, p[at+n:])
		return trim(c)
	}
	// An if: or route: rule or a drop: rule with an expression, which may have begun on a line above.
	above, within := openRule(strings.Split(text[:cur], "\n"))
	word := strings.LastIndexAny(p, "(,;: \t") + 1
	if within || match.IsDropExpr(p[base:]) || base == 0 && (match.IsRoute(p) || lo == "if:" || lo == "route:") || above != "" && word > 0 && strings.Contains(lo, ":") && slices.ContainsFunc([]string{"then:", "else:", "finally:"}, func(w string) bool { return strings.HasPrefix(lo, w) }) {
		if strings.LastIndexByte(p, '[') > strings.LastIndexByte(p, ']') || strings.Contains(p, " #") {
			return nil // within options, or a comment
		}
		typed := p[word:]
		from(word)
		items, names := ruleItems(above + p[:word])
		add(items, typed)
		if names {
			recent(o.Recent.Names, typed, "recent", "a site seen lately")
		}
		return trim(c)
	}
	if above != "" && word == 0 {
		items, _ := ruleItems(above)
		add(items, p)
	}
	// A site, maybe after ! or drop:/session:.
	at, drop := base, false
	if strings.HasPrefix(lo[at:], "!") {
		at++
	}
	for _, k := range []string{"drop", "session"} {
		rest, ok := strings.CutPrefix(lo[at:], k)
		if ok && strings.HasPrefix(rest, "[") {
			if i := strings.IndexByte(rest, ']'); i >= 0 {
				rest = rest[i+1:]
			}
		}
		if ok && strings.HasPrefix(rest, ":") {
			at = len(lo) - len(rest) + 1
			drop = k == "drop"
		}
	}
	for strings.HasPrefix(lo[at:], "=") || strings.HasPrefix(lo[at:], ".") || strings.HasPrefix(lo[at:], "~") || strings.HasPrefix(lo[at:], "**.") || strings.HasPrefix(lo[at:], "*.") {
		switch {
		case strings.HasPrefix(lo[at:], "**."):
			at += 3
		case strings.HasPrefix(lo[at:], "*."):
			at += 2
		default:
			at++
		}
	}
	typed := p[at:]
	from(at)
	if at == base {
		if base == 0 && o.Mode == ModeAny {
			add(startApps, typed)
		}
		add(startSites, typed)
		if base > 0 {
			// Refused in a rule for one app.
			c.Items = slices.DeleteFunc(c.Items, func(it Item) bool { return match.IsRoute(it.Text + "x") })
		}
		if base == 0 {
			add(startAppSites, typed)
		}
	}
	if drop && strings.HasSuffix(lo[:at], ":") {
		add(exprItems, typed)
	}
	recent(o.Recent.Names, typed, "recent", "a site seen lately")
	return trim(c)
}

// lowerASCII lowers A to Z only, which keeps every byte's place.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func trim(c *Completion) *Completion {
	seen := map[string]bool{}
	out := c.Items[:0]
	for _, it := range c.Items {
		if !seen[it.Text] {
			seen[it.Text] = true
			out = append(out, it)
		}
	}
	if len(out) > maxItems {
		out = out[:maxItems]
	}
	c.Items = out
	return c
}

// byteAt turns a UTF-16 offset into a byte offset of s.
func byteAt(s string, off int) int {
	if off <= 0 {
		return 0
	}
	n := 0
	for i, r := range s {
		if n >= off {
			return i
		}
		n += len(utf16.Encode([]rune{r}))
	}
	return len(s)
}

// names are the programs' file names.
func names(paths []string) []string {
	var out []string
	for _, p := range paths {
		if b := path.Base(strings.ReplaceAll(p, `\`, "/")); b != "" && b != "." && b != "/" {
			out = append(out, b)
		}
	}
	return out
}

// folders are the folders the programs are in, and the app bundles.
func folders(paths []string) []string {
	var out []string
	for _, p := range paths {
		if b := bundle(p); b != "" {
			out = append(out, path.Dir(b))
		}
		out = append(out, path.Dir(p))
	}
	return out
}

// bundles are the apps (.app bundles) the programs belong to, else the
// programs themselves.
func bundles(paths []string) []string {
	var out []string
	for _, p := range paths {
		if b := bundle(p); b != "" {
			out = append(out, b)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func bundle(p string) string {
	if i := strings.Index(p, ".app/"); i >= 0 {
		return p[:i+4]
	}
	return ""
}

// FromRecords picks recent names, programs and ids, newest first, each
// once. records are oldest first.
func FromRecords(n int, get func(i int) (name, app, id string)) Recent {
	var r Recent
	seen := map[string]bool{}
	for i := n - 1; i >= 0; i-- {
		name, app, id := get(i)
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if name != "" && !seen["n"+name] {
			seen["n"+name] = true
			r.Names = append(r.Names, name)
		}
		if app != "" && !seen["a"+app] {
			seen["a"+app] = true
			r.Apps = append(r.Apps, app)
		}
		if id != "" && !seen["i"+id] {
			seen["i"+id] = true
			r.IDs = append(r.IDs, id)
		}
	}
	return r
}

// local: looking for the file at path (as config.ParseApp has it) asks
// this device only. On Windows, //host/share is another computer, which
// the helper would sign in to as the system.
func local(path, goos string) bool {
	return goos != "windows" || len(path) > 2 && path[1] == ':' && path[2] == '/'
}
