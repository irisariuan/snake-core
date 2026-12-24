package suggest

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// option is an option of drop[...]:, route[...]:, session[...]: and the
// others with the values suggested for it. Which rules take it, and with which other
// options, is asked of the rules' own parser (optionRule.takes).
type option struct {
	name, detail string
	values       []Item
}

var ruleOptions = []option{
	{"type", "what the app sees when it is blocked", []Item{
		{Text: "reject", Detail: "refused at once", Kind: "value"},
		{Text: "pretend", Detail: "opened, then never answered", Kind: "value"},
	}},
	{"blockDNS", "whether lookups of the name are blocked too", []Item{
		{Text: "true", Detail: "a lookup answers that there is no such name", Kind: "value"},
		{Text: "false", Detail: "only connections are blocked (the default)", Kind: "value"},
	}},
	{"ttl", "how long the rule holds", []Item{
		{Text: "10m", Detail: "10 minutes", Kind: "value"},
		{Text: "1h", Detail: "1 hour", Kind: "value"},
		{Text: "24h", Detail: "1 day", Kind: "value"},
		{Text: "-1", Detail: "it never ends by itself", Kind: "value"},
	}},
	{"set", "what a lookup does to the rule", []Item{
		{Text: "on", Detail: "switches it on (the default)", Kind: "value"},
		{Text: "off", Detail: "switches it off", Kind: "value"},
		{Text: "toggle", Detail: "switches it on and off in turn", Kind: "value"},
	}},
	{"onlookup", "what the time is counted from", []Item{
		// false first: with true a connection without a lookup passes.
		{Text: "false", Detail: "the last connection (the default)", Kind: "value"},
		{Text: "true", Detail: "the last lookup; without one, no effect", Kind: "value"},
	}},
	{"matchReverseDNS", "an address counts by its own name too", []Item{
		{Text: "true", Detail: "when an app uses an address it never looked up", Kind: "value"},
		{Text: "false", Detail: "only names that were looked up (the default)", Kind: "value"},
	}},
	{"mode", "what redirect: does", []Item{
		{Text: "connect", Detail: "connect to the other server, unseen by the app (the default)", Kind: "value"},
		{Text: "browser", Detail: "tell the browser to go there", Kind: "value"},
	}},
	{"share", "who else the rule holds for", []Item{
		// Devices and groups work on routers only: Rule.Share.
		{Text: "global", Detail: "every device of the policy", Kind: "value"},
	}},
	{"onfail", "what happens when the extension gives no answer", []Item{
		{Text: "block", Detail: "the connection is blocked", Kind: "value"},
	}},
}

// optionRule is a rule whose options are being typed.
type optionRule struct {
	word   string                 // drop, route, session, redirect or extension
	branch bool                   // an action of an if: rule
	target string                 // what the rule is about, as far as it matters
	app    func(rule string) bool // Rule.App
	share  []Item                 // Rule.Share
}

// takes reports whether the rule can be saved with these options.
func (r optionRule) takes(opts string) bool {
	rule := r.word + "[" + opts + "]:" + r.target
	switch {
	case r.branch:
		_, err := match.ParseRoute("if:example.com;then:" + rule)
		return err == nil
	case r.app != nil:
		return r.app(rule)
	}
	_, errs := match.Compile([]string{rule})
	return len(errs) == 0
}

// values are the values of o the rule takes; with writes the options with
// one. The parser lets an option that is off stand anywhere, so false alone
// is no reason to offer it.
func (r optionRule) values(o option, with func(v string) string) []Item {
	var out []Item
	useful := false
	vals := o.values
	if o.name == "share" {
		vals = slices.Concat(vals, r.share)
	}
	for _, v := range vals {
		if r.takes(with(v.Text)) {
			out = append(out, v)
			useful = useful || v.Text != "false"
		}
	}
	if !useful {
		return nil
	}
	return out
}

// optionStart finds the options that are open at the end of p, the line up
// to the cursor, whose site rule starts at base: where the text between
// the brackets starts, and the word in front of them.
func optionStart(p string, base int) (at int, word string, ok bool) {
	i := strings.LastIndexByte(p, '[')
	if i < base || strings.Contains(p[i:], "]") || strings.Contains(p[:i], " #") {
		return 0, "", false
	}
	for _, w := range []string{"drop", "route", "session", "redirect", "extension"} {
		n := i - len(w)
		if n >= base && strings.EqualFold(p[n:i], w) && (n == base || strings.IndexByte(":; \t", p[n-1]) >= 0) {
			return i + 1, w, true
		}
	}
	return 0, "", false
}

// optionItems suggests how the options go on after typed, the text between
// the bracket and the cursor: a name, a value, or their end. before is
// the rule in front of the word, with the lines above that belong to it,
// after the rest of the line. from is where in typed the items go.
func (s Rule) optionItems(word, before, typed, after string) (items []Item, from int) {
	before = strings.ToLower(strings.TrimSpace(before))
	r := optionRule{word: word, app: s.App, share: s.Share, target: "example.com"}
	for _, w := range []string{"then:", "else:", "finally:"} {
		r.branch = r.branch || strings.HasSuffix(before, w)
	}
	if word == "redirect" {
		r.target = "example.com;to:www.example.com"
	}
	if word == "extension" {
		r.target = "name"
	}
	if before != "" && (s.App != nil || !r.branch) {
		return nil, 0
	}
	// Options that are closed already: what follows the cursor counts too.
	later, tail, closed := strings.Cut(after, "]")
	if closed = closed && !strings.Contains(later, "["); closed {
		if later = strings.TrimSpace(later); later != "" && later[0] != ';' && later[0] != ',' {
			return nil, 0 // within a word
		}
		tail = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(tail, ":")))
		switch {
		case word == "redirect", word == "extension":
		case strings.HasPrefix(tail, "asn:"):
			r.target = "asn:1"
		case strings.HasPrefix(tail, "cidr:"), strings.HasPrefix(tail, "ip:"):
			r.target = "cidr:192.0.2.0/24"
		}
	} else {
		later = ""
	}
	from = strings.LastIndexAny(typed, ";,") + 1
	from += len(typed[from:]) - len(strings.TrimLeft(typed[from:], " \t"))
	prior, cur := typed[:from], typed[from:]

	// values are the values of o beside the text beside; with writes the
	// options with one. A share= value that stands there is left out.
	values := func(o option, beside string, with func(v string) string) []Item {
		items := r.values(o, with)
		if o.name != "share" {
			return items
		}
		there := map[string]bool{}
		for _, f := range strings.FieldsFunc(beside, func(c rune) bool { return c == ';' || c == ',' }) {
			if k, v, _ := strings.Cut(f, "="); strings.EqualFold(strings.TrimSpace(k), o.name) {
				there[strings.ToLower(strings.TrimSpace(v))] = true
			}
		}
		return slices.DeleteFunc(items, func(v Item) bool { return there[strings.ToLower(v.Text)] })
	}
	// names are the options that can stand beside the text beside.
	names := func(beside string) (out []Item) {
		used := map[string]bool{}
		for _, f := range strings.FieldsFunc(beside, func(c rune) bool { return c == ';' || c == ',' }) {
			k, _, _ := strings.Cut(f, "=")
			used[strings.ToLower(strings.TrimSpace(k))] = true
		}
		for _, o := range ruleOptions {
			// share= can stand there again: another group.
			if used[strings.ToLower(o.name)] && (o.name != "share" || len(r.share) == 0) {
				continue
			}
			if len(values(o, beside, func(v string) string { return beside + ";" + o.name + "=" + v })) > 0 {
				out = append(out, Item{Text: o.name + "=", Detail: o.detail, Kind: "keyword"})
			}
		}
		return out
	}

	key, val, value := strings.Cut(cur, "=")
	if !value {
		return names(prior + later), from
	}
	from += len(key) + 1
	from += len(val) - len(strings.TrimLeft(val, " \t"))
	val = strings.TrimSpace(val)
	with := func(v string) string { return prior + key + "=" + v + later }
	for _, o := range ruleOptions {
		if strings.EqualFold(o.name, strings.TrimSpace(key)) {
			items = values(o, prior+later, with)
		}
	}
	if val != "" && r.takes(with(val)) {
		if !closed {
			items = append(items, Item{Text: val + "]:", Detail: "end the options", Kind: "keyword"})
		}
		if len(names(with(val))) > 0 {
			items = append(items, Item{Text: val + ";", Detail: "add another option", Kind: "keyword"})
		}
	}
	return items, from
}
