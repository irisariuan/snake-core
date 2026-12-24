// Package suggest says how a site rule can go on at the cursor, for the
// rule editors of the apps and of the router's web page: rule words,
// options in brackets with their values, and the parts of if: rules. What
// fits is asked of the parser that reads the rule when it is saved.
//
// The details are texts that both sides translate (i18n/core.txt in
// snake-app, web/i18n/daemon.txt in snake): add a new one there.
package suggest

import (
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/irisariuan/snake-core/shared/match"
)

// Item is one suggestion.
type Item struct {
	Text   string `json:"text"`             // what replaces Start..End
	Detail string `json:"detail,omitempty"` // a few words on what it means
	Kind   string `json:"kind"`             // keyword | value | recent | path | name
}

// Completion is what can go at the cursor: Items replace the text from
// Start to End (offsets into the whole text, in UTF-16 code units).
type Completion struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Items []Item `json:"items"`
}

// Rule is what the caller knows about the rule at the cursor.
type Rule struct {
	// Base is where the site rule starts in its line, behind leading
	// spaces: 0, or the length of the app part of a rule for one app.
	Base int
	// App says whether a rule for one app can be saved as this site
	// rule. nil: the rule is not for one app.
	App func(rule string) bool
	// Start is what can stand at the start of the rule: Start of this
	// package, and what only the caller has.
	Start []Item
	// Names are the sites seen lately, newest first.
	Names []string
	// Share are values of share= besides global: device groups.
	Share []Item
	// Extensions are the names of the extensions. nil: extension: rules are
	// not suggested, as nobody here asks them.
	Extensions []string
}

// ExtensionStart are the beginnings of a rule that asks an extension.
var ExtensionStart = []Item{
	{Text: "extension:", Detail: "ask an extension, a script of your own", Kind: "keyword"},
	{Text: "extension[onfail=block]:", Detail: "ask an extension, and block if it gives no answer", Kind: "keyword"},
}

// Start are the beginnings of a site rule.
var Start = []Item{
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
	{Text: "redirect:", Detail: "connect to another site or address instead", Kind: "keyword"},
	{Text: "redirect[mode=browser]:", Detail: "send the browser to another site instead", Kind: "keyword"},
	{Text: "if:", Detail: "a rule that depends on which sites are open", Kind: "keyword"},
	{Text: "route:", Detail: "route what and:( ), or:( ) and not: describe", Kind: "keyword"},
	{Text: "route[", Detail: "route with options, such as ttl=10m", Kind: "keyword"},
	{Text: "session:", Detail: "route only for the device that looked the name up", Kind: "keyword"},
	{Text: "session[", Detail: "a session with options, such as ttl=10m", Kind: "keyword"},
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
	b := strings.NewReplacer(" ", "", "\t", "").Replace(Lower(before))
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

// Spans reports whether a rule can go on over lines.
func Spans(rule string) bool { return match.IsRoute(rule) || match.IsDropExpr(rule) }

// openRule returns the if:, route: or drop: rule that the line before the last
// one of lines belongs to, and whether the last line is surely part of it.
func openRule(lines []string) (rule string, within bool) {
	n := len(lines) - 1
	if n == 0 || !slices.ContainsFunc(lines[:n], Spans) {
		return "", false
	}
	// Any text on the last line: Group ends a rule at a blank one.
	g := match.Group(append(slices.Clone(lines[:n]), "x"))
	last := g[len(g)-1]
	if last.First < n {
		return strings.TrimSuffix(last.Text, "x"), Spans(last.Text)
	}
	if prev := g[len(g)-2]; match.IsRoute(prev.Text) {
		return prev.Text + "\n", false
	}
	return "", false
}

const maxItems = 50

var toItem = Item{Text: "to:", Detail: "the site or address to connect to instead", Kind: "keyword"}

// redirectItems suggests how the redirect: rule at base of p goes on.
func (r Rule) redirectItems(c *Completion, p string, base int, from func(int)) *Completion {
	if strings.Contains(p, " #") {
		return nil // a comment
	}
	if _, to, ok := match.CutRedirect(p[base:]); ok {
		from(len(p) - len(to))
		c.Recent(r.Names, to, "recent", "a site seen lately")
		return c.Trim()
	}
	at := base + strings.IndexByte(p[base:], ':') + 1
	if i := strings.LastIndexByte(p, ';'); i >= at {
		i += 1 + len(p[i+1:]) - len(strings.TrimLeft(p[i+1:], " \t"))
		from(i)
		c.Add([]Item{toItem}, p[i:])
		return c.Trim()
	}
	at += len(p[at:]) - len(strings.TrimLeft(p[at:], " \t=.~"))
	from(at)
	c.Recent(r.Names, p[at:], "recent", "a site seen lately")
	return c.Trim()
}

var isItem = Item{Text: "is:", Detail: "only when the extension answers with this word", Kind: "keyword"}

// extensionItems suggests how the extension: rule at base of p goes on.
func (r Rule) extensionItems(c *Completion, p string, base int, from func(int)) *Completion {
	at := base + strings.IndexByte(p[base:], ':') + 1
	if at == base || strings.Contains(p, " #") {
		return nil // a comment, or no : yet
	}
	semi := strings.IndexByte(p[at:], ';')
	if semi >= 0 {
		at += semi + 1
	}
	at += len(p[at:]) - len(strings.TrimLeft(p[at:], " \t"))
	from(at)
	if semi >= 0 {
		c.Add([]Item{isItem}, p[at:])
	} else {
		c.Recent(r.Extensions, p[at:], "extension", "an extension of yours")
	}
	return c.Trim()
}

// Complete suggests how the rule goes on at cursor, an offset into text in
// UTF-16 code units. The line is not one about apps.
func (r Rule) Complete(text string, cursor int) *Completion {
	// The cursor's byte offset, its line and the line's text before it.
	cur := ByteAt(text, cursor)
	ls := strings.LastIndexByte(text[:cur], '\n') + 1
	before := text[ls:cur]
	lead := len(before) - len(strings.TrimLeft(before, " \t"))
	p := before[lead:]
	lo := Lower(p) // as long as p: offsets fit both
	base := r.Base
	c := &Completion{End: cursor, Items: []Item{}}
	from := func(b int) { c.Start = Units(text[:ls+lead+b]) }
	if strings.HasPrefix(lo, "#") {
		return nil
	}
	if strings.HasPrefix(lo[base:], "asn:") || strings.HasPrefix(lo[base:], "cidr:") || strings.HasPrefix(lo[base:], "ip:") {
		return nil
	}
	if at, w, ok := optionStart(p, base); ok {
		before := p[base : at-1-len(w)]
		if above, within := openRule(strings.Split(text[:cur], "\n")); base == 0 && (within || strings.HasSuffix(strings.TrimSpace(above), ":")) {
			before = above + before
		}
		after, _, _ := strings.Cut(text[cur:], "\n")
		items, n := r.optionItems(w, before, p[at:], after)
		from(at + n)
		c.Add(items, p[at+n:])
		return c.Trim()
	}
	if match.IsRedirect(p[base:]) {
		return r.redirectItems(c, p, base, from)
	}
	if match.IsExtension(p[base:]) {
		return r.extensionItems(c, p, base, from)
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
		c.Add(items, typed)
		if names {
			c.Recent(r.Names, typed, "recent", "a site seen lately")
		}
		return c.Trim()
	}
	if above != "" && word == 0 {
		items, _ := ruleItems(above)
		c.Add(items, p)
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
		c.Add(r.Start, typed)
		if r.Extensions != nil && r.App == nil {
			c.Add(ExtensionStart, typed)
		}
	}
	if drop && strings.HasSuffix(lo[:at], ":") {
		c.Add(exprItems, typed)
	}
	c.Recent(r.Names, typed, "recent", "a site seen lately")
	return c.Trim()
}

// Lower lowers A to Z only, which keeps every byte's place.
func Lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Add adds the items that go on from what is typed.
func (c *Completion) Add(items []Item, typed string) {
	for _, it := range items {
		if strings.HasPrefix(strings.ToLower(it.Text), strings.ToLower(typed)) && !strings.EqualFold(it.Text, typed) {
			c.Items = append(c.Items, it)
		}
	}
}

// Recent adds what was seen lately and holds what is typed, first what
// starts with it.
func (c *Completion) Recent(list []string, typed, kind, detail string) {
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

// Trim drops repeated items, and the last ones of too many.
func (c *Completion) Trim() *Completion {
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

// ByteAt turns a UTF-16 offset into a byte offset of s.
func ByteAt(s string, off int) int {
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

// Units is the length of s in UTF-16 code units.
func Units(s string) int {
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
