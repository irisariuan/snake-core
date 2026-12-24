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
	word("site:", "open a site, and say what to do with its traffic"),
	word("site[", "with options, such as in=upload"),
	word("site:mode:global;", "for every site that other lines open"),
}, slices.DeleteFunc(slices.Clone(suggest.Start), func(it suggest.Item) bool {
	return !slices.Contains([]string{"**.", "=", "~", "re:", "!"}, it.Text)
})...)

var (
	verbItems = []suggest.Item{
		word("block", "refuse every request that Snake can open"),
		word("block:", "refuse what contains a text"),
		word("record", "mark every request in the live traffic"),
		word("record:", "mark what contains a text in the live traffic"),
		word("replace:", "put another text in place of one"),
		word("remove:", "take a text out"),
	}
	toItems  = []suggest.Item{word("to:", "the text to put there instead")}
	optItems = []suggest.Item{
		word("in=", "which way: upload or download"),
		word("part=", "where to look: url, headers or body"),
		word("regex=", "the text is a regular expression"),
		word("path=", "only below this path"),
		word("app=", "only for this app"),
	}
	optValues = map[string][]suggest.Item{
		"in": {
			{Text: content.Upload, Detail: "what the device sends", Kind: "value"},
			{Text: content.Download, Detail: "what the site answers", Kind: "value"},
		},
		"part": {
			{Text: content.URL, Detail: "the address of the request", Kind: "value"},
			{Text: content.Headers, Detail: "the headers, as name: value", Kind: "value"},
			{Text: content.Body, Detail: "the contents, if they are text", Kind: "value"},
		},
		"regex": {{Text: "true", Kind: "value"}},
	}
)

// Complete suggests how a line goes on at cursor, an offset into text in
// UTF-16 code units. names are the sites seen lately. apps says whether the
// caller has rules for apps.
func Complete(text string, cursor int, names []string, apps bool) *suggest.Completion {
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
	p, ok, _ := Cut(line)
	lead := len(line) - len(strings.TrimLeft(line, " \t"))
	verbs := slices.DeleteFunc(slices.Clone(verbItems), func(it suggest.Item) bool {
		// Without a text there is nothing to look for in a part of a request.
		return !strings.HasSuffix(it.Text, ":") && slices.ContainsFunc(p.Params, func(o Param) bool { return o.Name == "in" || o.Name == "part" || o.Name == "regex" })
	})
	switch {
	case p.Comment.To > 0:
		return nil
	case p.Verb != "" && p.Colon:
		if i := strings.LastIndexByte(line, ';'); p.Verb == content.Replace && !p.HasTo && i >= p.Word.To {
			c.Add(toItems, from(i+1))
			return c.Trim()
		}
		return nil
	case p.Open && (p.Not || strings.Count(line, "[") != strings.Count(line, "]")+1):
		return nil // nothing to do behind !, or an app's own options
	case p.Open:
		if n := len(p.Params); n > 0 && p.Params[n-1].Set && !strings.HasSuffix(strings.TrimRight(line, " \t"), ";") {
			o := p.Params[n-1]
			c.Add(optValues[o.Name], from(o.Key.To))
			return c.Trim()
		}
		typed := from(max(p.Head.To, strings.LastIndexByte(line, ';')+1))
		for _, it := range optItems {
			name := strings.TrimSuffix(it.Text, "=")
			if name == "app" && apps || name != "app" && !slices.ContainsFunc(p.Params, func(o Param) bool { return o.Set && o.Name == name }) {
				c.Add([]suggest.Item{it}, typed)
			}
		}
		return c.Trim()
	case ok && p.Not && strings.Contains(line, ";"):
		return nil
	case p.Verb != "" && len(p.Other) == 0:
		c.Add(verbs, from(p.Word.From+1))
		return c.Trim()
	case len(p.Other) == 1 && p.Verb == "":
		c.Add(verbs, from(p.Other[0].From+1))
		return c.Trim()
	case p.Verb != "" || len(p.Other) > 0:
		return nil
	}
	r := suggest.Rule{Names: names, Start: Start}
	if p.Head.To > 0 { // only a site can follow
		r.Start = slices.DeleteFunc(slices.Clone(Start), func(it suggest.Item) bool {
			return it.Text == "!" || strings.HasPrefix(it.Text, "site")
		})
		if !p.Not {
			r.Start = append(r.Start, word("mode:global;", "for every site that other lines open"))
		}
		r.Base = max(p.Head.To, p.Tail.To) - lead
	}
	return r.Complete(text, cursor)
}
