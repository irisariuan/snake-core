package hiss

// The two places that have rules today. A new command or condition is a line
// here, and what carries it out.

var directions = []string{"request_url", "request_headers", "request_body", "response_headers", "response_body", "messages", "messages_sent", "messages_received"}

var appParams = []Param{
	{Name: "name", Kind: Text}, {Name: "id", Kind: Text, Named: true}, {Name: "folder", Kind: Text, Named: true},
	{Name: "exact", Kind: Text, Named: true}, {Name: "where", Kind: Text, Named: true}, {Name: "pid", Kind: Number, Named: true},
	{Name: "children", Kind: Any, Named: true},
}

var connectionFacts = []Fact{
	{Name: "app", Kind: Bool, Params: appParams},
	{Name: "device", Kind: Bool, Params: []Param{{Name: "name", Kind: Text, Must: true}}},
	{Name: "network", Kind: Bool, Params: []Param{{Name: "name", Kind: Text, Must: true}}},
	{Name: "port", Kind: Number},
	{Name: "protocol", Kind: Word, Words: []string{"tcp", "udp", "quic"}},
	{Name: "time", Kind: Time},
	{Name: "weekday", Kind: Word, Words: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}},
	{Name: "connected", Kind: Bool, Params: []Param{{Name: "to", Kind: Site, Must: true}}},
}

// parts of the request that "..." can have in it. No text gives these names to
// something else.
var parts = []string{"url", "host", "path", "query", "method"}

var set = Action{Name: "set", All: true, Params: []Param{
	{Name: "var", Kind: Var, Must: true}, {Name: "to", Kind: Any, Must: true}, {Name: "for", Kind: Long, Named: true}}}

func lasting(more ...Param) []Param {
	return append(more,
		Param{Name: "for", Kind: Long, Named: true},
		Param{Name: "share", Kind: Any, Named: true})
}

// Connections are the rules of a policy.
var Connections = &Place{
	Name: "connections", Default: "route",
	Triggers: []Trigger{
		{Name: "connect", Of: Target},
		{Name: "lookup", Of: Site, Actions: []string{"route", "drop", "set"}, Lasting: []string{"route", "drop"}},
		{Name: "join", Of: Text, Fact: "network", Actions: []string{"set"}},
		{Name: "leave", Of: Text, Fact: "network", Actions: []string{"set"}},
	},
	Facts: append([]Fact{{Name: "extension", Kind: Text, Params: []Param{{Name: "name", Kind: Text, Must: true}, {Name: "on_fail", Kind: Word, Words: []string{"drop"}, Named: true}}}}, connectionFacts...),
	Actions: []Action{
		{Name: "drop", Rank: 1, Params: lasting(Param{Name: "reply", Kind: Word, Named: true, Words: []string{"refuse", "pretend"}}, Param{Name: "dns", Kind: Bool, Named: true})},
		{Name: "redirect", Rank: 2, Params: []Param{{Name: "to", Kind: Target, Must: true}}},
		{Name: "route", Rank: 3, Params: lasting(Param{Name: "reverse_dns", Kind: Bool, Named: true})},
		set,
	},
}

func where(must Kind, words []string, name string) Param {
	return Param{Name: name, Kind: must, Words: words, Named: true}
}

// Interception are the rules for what is inside of a site's traffic.
var Interception = &Place{
	Name: "interception", Default: "inspect",
	Parts: parts,
	// What the site answers starts nothing of its own: status, response_body
	// and the like say that a rule waits for it.
	Triggers: []Trigger{{Name: "request", Of: Target}},
	Facts: append([]Fact{
		{Name: "method", Kind: Word},
		{Name: "status", Kind: Number},
		{Name: "param", Kind: Text, Params: []Param{{Name: "name", Kind: Text, Must: true}}},
		{Name: "request_header", Kind: Text, Params: []Param{{Name: "name", Kind: Text, Must: true}}},
		{Name: "response_header", Kind: Text, Params: []Param{{Name: "name", Kind: Text, Must: true}}},
		{Name: "anywhere", Kind: Text},
		{Name: "request_url", Kind: Text}, {Name: "request_headers", Kind: Text}, {Name: "request_body", Kind: Text},
		{Name: "response_headers", Kind: Text}, {Name: "response_body", Kind: Text},
		{Name: "messages", Kind: Text}, {Name: "messages_sent", Kind: Text}, {Name: "messages_received", Kind: Text},
	}, connectionFacts...),
	Actions: []Action{
		{Name: "drop", Rank: 1},
		{Name: "fake", Rank: 2, Params: []Param{{Name: "body", Kind: Text}, {Name: "status", Kind: Number, Named: true}, {Name: "type", Kind: Text, Named: true},
			{Name: "header", Kind: Text, Named: true}, {Name: "delay", Kind: Long, Named: true}, {Name: "encoding", Kind: Word, Words: []string{"text", "base64"}, Named: true}}},
		{Name: "rewrite", Rank: 3, Params: []Param{{Name: "to", Kind: Any, Must: true}}},
		{Name: "inspect", All: true},
		{Name: "record", All: true},
		{Name: "replace", All: true, Params: []Param{{Name: "text", Kind: Text, Must: true}, {Name: "to", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "remove", All: true, Params: []Param{{Name: "text", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "append", All: true, Params: []Param{{Name: "text", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "set_header", All: true, Params: []Param{{Name: "name", Kind: Text, Must: true}, {Name: "value", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "add_header", All: true, Params: []Param{{Name: "name", Kind: Text, Must: true}, {Name: "value", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "remove_header", All: true, Params: []Param{{Name: "name", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "set_field", All: true, Params: []Param{{Name: "field", Kind: Text, Must: true}, {Name: "value", Kind: Any, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "append_field", All: true, Params: []Param{{Name: "field", Kind: Text, Must: true}, {Name: "value", Kind: Any, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "remove_field", All: true, Params: []Param{{Name: "field", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "slow", All: true, Params: []Param{{Name: "delay", Kind: Long, Named: true}, {Name: "speed", Kind: Speed, Named: true}}},
		{Name: "run", All: true, Params: []Param{{Name: "extension", Kind: Text, Must: true}, {Name: "on_fail", Kind: Word, Words: []string{"drop"}, Named: true}}},
		set,
	},
}
