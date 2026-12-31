package sitelist

import (
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/suggest"
)

func word(text, detail string) suggest.Item {
	return suggest.Item{Text: text, Detail: detail, Kind: "keyword"}
}

// Start are the beginnings of a line that an editor of the list suggests.
var Start = append([]suggest.Item{
	word("drop:", "block every request to a site, or what contains a text"),
	word("record:", "mark a site's requests in the live traffic"),
	word("replace:", "put another text in place of one"),
	word("remove:", "take a text out"),
	word("append:", "add a text at the end of what a site sends"),
	word("header:", "set, add or delete a header"),
	word("rewrite:", "ask the site for another path, or another site"),
	word("slow:", "delay a site or slow it down"),
	word("extension:", "ask an extension, a script of your own"),
	word("fake:", "answer a site's requests yourself"),
}, slices.DeleteFunc(slices.Clone(suggest.Start), func(it suggest.Item) bool {
	return !slices.Contains([]string{"**.", "=", "~", "re:", "!"}, it.Text)
})...)

var (
	textItems = []suggest.Item{word("text:", "only what contains this text")}
	// keyItems are what goes behind a site, by the command.
	keyItems = map[string][]suggest.Item{
		replace:  {word("text:", "the text to replace"), word("field:", "a field of JSON, such as user.name")},
		remove:   {word("text:", "the text to take out"), word("field:", "a field of JSON, such as user.name")},
		appendTo: {word("body:", "the text to add"), word("field:", "a list in JSON, or a new field")},
		header: {word("set:", "a header in place of the one there is"), word("add:", "one more header"),
			word("delete:", "the name of a header to take out")},
		rewrite:   {word("to:", "the new path, such as /v2, or another site with it")},
		extension: {word("run:", "the name of an extension")},
		slow:      nil,
	}
	valueItems = []suggest.Item{word("value:", "what to put there")}
	fieldTo    = []suggest.Item{word("to:", "what to put in the field instead")}
	toItems    = []suggest.Item{word("to:", "the text to put there instead")}
	optItems   = []suggest.Item{
		word("in=", "which way: upload or download"),
		word("part=", "where to look: url, headers, body or message"),
		word("regex=", "the text is a regular expression"),
		word("method=", "only for this kind of request"),
		word("status=", "only for answers such as 404 or 4xx"),
		word("param=", `only with this in the address, as in "id=1"`),
		word("reqheader=", `only if the request has this header, as in "X-Test: 1"`),
		word("respheader=", `only if the answer has this header, as in "Content-Type: text/html*"`),
		word("delay=", "how long to wait first, such as 2s"),
		word("onfail=", "what happens when the extension gives no answer"),
		word("speed=", "how much a second: 50KB or 2Mbit"),
		word("app=", "only for this app"),
	}
	bodyItems = []suggest.Item{word("body:", "what is answered")}
	fakeItems = []suggest.Item{
		word("status=", "the status, such as 404"),
		word("type=", "what the body is, such as application/json"),
		word("header=", `a header of the answer, as in "X-Test: 1"`),
		word("method=", "only for this kind of request"),
		word("delay=", "how long to wait first, such as 2s"),
		word("param=", `only with this in the address, as in "id=1"`),
		word("reqheader=", `only if the request has this header, as in "X-Test: 1"`),
		word("vars=", "{path} and others stand for the request's own"),
		word("as=", "how the body is written"),
		word("part=", "where to look: url, headers or body"),
		word("regex=", "the text is a regular expression"),
		word("app=", "only for this app"),
	}
	fakeValues = map[string][]suggest.Item{
		"in": nil, // a fake response is for what is asked
		"status": {
			{Text: "200", Detail: "OK", Kind: "value"}, {Text: "204", Detail: "No Content", Kind: "value"},
			{Text: "302", Detail: "Found", Kind: "value"}, {Text: "400", Detail: "Bad Request", Kind: "value"},
			{Text: "401", Detail: "Unauthorized", Kind: "value"}, {Text: "403", Detail: "Forbidden", Kind: "value"},
			{Text: "404", Detail: "Not Found", Kind: "value"}, {Text: "429", Detail: "Too Many Requests", Kind: "value"},
			{Text: "500", Detail: "Internal Server Error", Kind: "value"}, {Text: "503", Detail: "Service Unavailable", Kind: "value"},
		},
		"type": {
			{Text: "application/json", Kind: "value"}, {Text: "text/html", Kind: "value"},
			{Text: "text/plain", Kind: "value"}, {Text: "application/xml", Kind: "value"},
		},
		"method": {
			{Text: "GET", Kind: "value"}, {Text: "POST", Kind: "value"}, {Text: "PUT", Kind: "value"},
			{Text: "PATCH", Kind: "value"}, {Text: "DELETE", Kind: "value"},
		},
		"delay": {{Text: "500ms", Kind: "value"}, {Text: "2s", Kind: "value"}, {Text: "10s", Kind: "value"}},
		"vars":  {{Text: "true", Kind: "value"}},
		"part":  partItems[:3],
		"as": {
			{Text: asBase64, Detail: "for pictures and other files", Kind: "value"},
		},
	}
	partItems = []suggest.Item{
		{Text: content.URL, Detail: "the address of the request", Kind: "value"},
		{Text: content.Headers, Detail: "the headers, as name: value", Kind: "value"},
		{Text: content.Body, Detail: "the contents, if they are text", Kind: "value"},
		{Text: content.InMessage, Detail: "the messages of a WebSocket, if they are text", Kind: "value"},
	}
	optValues = map[string][]suggest.Item{
		"in": {
			{Text: content.Upload, Detail: "what the device sends", Kind: "value"},
			{Text: content.Download, Detail: "what the site answers", Kind: "value"},
		},
		"part":   partItems,
		"onfail": {{Text: "block", Detail: "do not let it through", Kind: "value"}},
		"regex":  {{Text: "true", Kind: "value"}},
		"status": {
			{Text: "4xx", Detail: "what was wrong with the request", Kind: "value"}, {Text: "5xx", Detail: "what went wrong at the site", Kind: "value"},
			{Text: "404", Detail: "Not Found", Kind: "value"}, {Text: "200", Detail: "OK", Kind: "value"},
		},
		"speed": {{Text: "50KB", Detail: "a slow phone connection", Kind: "value"}, {Text: "1Mbit", Kind: "value"}, {Text: "10Mbit", Kind: "value"}},
	}
)

// InPolicy says what "*" alone on a line is. A list of no policy leaves the
// suggestion out.
const InPolicy = "every site in this policy's rules"

// Complete suggests how a line goes on at cursor, an offset into text in
// UTF-16 code units. names are the sites seen lately. apps says whether the
// caller has rules for apps, and extensions are the names of the person's.
func Complete(text string, cursor int, names []string, apps bool, extensions []string) *suggest.Completion {
	cur := suggest.ByteAt(text, cursor)
	start := strings.LastIndexByte(text[:cur], '\n') + 1
	line := text[start:cur]
	c := &suggest.Completion{End: cursor, Items: []suggest.Item{}}
	from := func(at int) string {
		at += len(line[at:]) - len(strings.TrimLeft(line[at:], " \t"))
		c.Start = suggest.Units(text[:start+at])
		return line[at:]
	}
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return nil
	}
	p, _, _ := Cut(line)
	lead := len(line) - len(strings.TrimLeft(line, " \t"))
	switch {
	case p.Comment.To > 0:
		return nil
	case p.HasTo && p.Verb == fake:
		return nil
	case p.HasText && p.Verb == extension:
		typed := from(p.Key.To)
		if len(p.Other) == 0 {
			c.Recent(extensions, typed, "extension", "an extension of yours")
		}
		return c.Trim()
	case p.HasText:
		second := map[string][]suggest.Item{replace + textKey: toItems, replace + fieldKey: fieldTo, appendTo + fieldKey: valueItems, fake + textKey: bodyItems}[p.Verb+p.By]
		if second == nil || p.HasTo || len(p.Other) != 1 || p.Other[0].From < p.Key.From {
			return nil
		}
		c.Add(second, from(p.Other[0].From+1))
		return c.Trim()
	case p.Open && (p.Not || p.Nested):
		return nil // nothing to do behind !, or an app's own options
	case p.Open:
		if n := len(p.Params); n > 0 && p.Params[n-1].Set && p.Params[n-1].Key.From >= p.Last {
			o := p.Params[n-1]
			values, more := optValues[o.Name], fakeValues[o.Name]
			if values == nil || p.Verb == fake && more != nil {
				values = more
			}
			if p.Verb == appendTo && o.Name == "part" {
				values = partItems[2:]
			}
			if p.Verb == extension && o.Name == "part" {
				values = partItems[3:]
			}
			if !slices.Contains(optionsOf(p.Verb), o.Name) {
				values = nil
			}
			c.Add(values, from(o.Key.To))
			return c.Trim()
		}
		typed := from(p.Last)
		items := optItems
		if p.Verb == fake {
			items = fakeItems
		}
		for _, it := range items {
			name := strings.TrimSuffix(it.Text, "=")
			if name == "app" && apps || name != "app" && slices.Contains(optionsOf(p.Verb), name) && (repeats[name] || !slices.ContainsFunc(p.Params, func(o Param) bool { return o.Set && o.Name == name })) {
				c.Add([]suggest.Item{it}, typed)
			}
		}
		return c.Trim()
	case len(p.Other) == 1 && p.Verb != "" && !p.Not:
		items, known := keyItems[p.Verb]
		switch {
		case p.Verb == fake:
			items = slices.Concat(textItems, bodyItems)
		case !known:
			items = textItems
		}
		c.Add(items, from(p.Other[0].From+1))
		return c.Trim()
	case len(p.Other) > 0:
		return nil
	}
	site := strings.TrimSpace(line[max(lead, p.Head.To, p.Tail.To):])
	if p.Verb != "" && (p.Not || strings.HasPrefix(site, "!")) {
		return nil
	}
	if site == "" || !strings.ContainsAny(site[:1], "=!") { // a name of one word needs one of them
		names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !strings.Contains(n, ".") })
	}
	r := suggest.Rule{Names: names, Start: Start}
	if p.Head.To > 0 { // only a site can follow
		r.Start = slices.DeleteFunc(slices.Clone(Start), func(it suggest.Item) bool {
			return it.Text == "!" || strings.HasSuffix(it.Text, ":") && it.Text != "re:"
		})
		r.Start = append(r.Start, word(All, "every site that other lines open"), word("**", "every site there is, except those behind !"))
		r.Base = max(p.Head.To, p.Tail.To) - lead
	}
	if site == "" || strings.Trim(site, "*") == "" {
		if p.Verb == "" {
			r.Start = append(slices.Clone(r.Start), word(All, InPolicy), word("**", "every site there is, except those behind !"))
		}
	}
	return r.Complete(text, cursor)
}
