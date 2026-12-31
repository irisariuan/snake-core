package hiss

import (
	"regexp"
	"strings"
)

// Op of a Node.
type Op string

const (
	OpAnd     Op = "and"
	OpOr      Op = "or"
	OpNot     Op = "not"
	OpSite    Op = "site"    // Text: a pattern for names, maybe with a path
	OpAddr    Op = "address" // Text: an address or a range
	OpNet     Op = "network" // Text: AS13335
	OpFact    Op = "fact"    // Text: its name, Args; alone: it is there, or true
	OpCompare Op = "compare" // Text: == != < <= > >= contains matches in; Kids: fact, value
	OpRef     Op = "ref"     // Text: $name
	OpText    Op = "text"
	OpRegex   Op = "regex"
	OpWord    Op = "word" // a number, a time, or a word such as POST
	OpList    Op = "list" // [a, b]
)

// Node is a part of a rule.
type Node struct {
	Op   Op
	Text string
	Fold bool // of a regex: capital letters make no difference
	// Fills: a text that still has $name in it, for what is only known when the
	// rule is used (see Set.Text). A $ that is only that is $$ then.
	Fills bool
	Kids  []*Node
	Args  []Arg
	tok   token
	late  bool // Fills, and all else is filled in

	m *matcher // made by the check
}

// Arg is NAME: VALUE, or only VALUE.
type Arg struct {
	Name  string
	Value *Node
}

// Do is an action with its arguments.
type Do struct {
	Name string
	Args []Arg
	tok  token
}

// stmt is what one line (or block) says.
type stmt struct {
	what   string // rule, if, const, var, fn
	target *Node
	parts  []part // of a rule: each starts it
	out    bool   // !TARGET
	do     []*Do
	name   string
	params []param
	body   []*stmt // of if
	other  []*stmt // of else
	pos    int
	end    int
}

type param struct {
	name string
	typ  string
	def  *Node
	tok  token
}

type parser struct {
	toks []token
	i    int
	src  string
}

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	wordRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:+-]*$`)
)

var reserved = map[string]bool{"and": true, "or": true, "not": true, "if": true, "else": true, "const": true, "var": true, "fn": true, "on": true, "contains": true, "matches": true, "in": true, "true": true, "false": true}

func (p *parser) cur() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}
func (p *parser) is(text string) bool {
	t := p.cur()
	return (t.kind == tPunct || t.kind == tWord) && t.text == text
}
func (p *parser) eat(text string) bool {
	if p.is(text) {
		p.next()
		return true
	}
	return false
}

// toLine goes on behind the end of the line, after a mistake.
func (p *parser) toLine() {
	for p.cur().kind != tNewline && p.cur().kind != tEOF {
		p.next()
	}
}

func parse(src string) ([]*stmt, []error) {
	toks, err := lex(src)
	if err != nil {
		return nil, []error{err}
	}
	p := &parser{toks: toks, src: src}
	var errs []error
	out := p.lines(false, &errs)
	return out, errs
}

func (p *parser) lines(inside bool, errs *[]error) (out []*stmt) {
	for {
		for p.cur().kind == tNewline {
			p.next()
		}
		switch {
		case p.cur().kind == tEOF:
			if inside {
				*errs = append(*errs, errAt(p.cur(), "a } is missing"))
			}
			return out
		case p.is("}"):
			if inside {
				p.next()
				return out
			}
			*errs = append(*errs, errAt(p.next(), "this } closes nothing"))
			continue
		}
		from := p.cur().pos
		st, err := p.stmt(errs)
		if err == nil && p.cur().kind != tNewline && p.cur().kind != tEOF && !p.is("}") {
			t := p.cur()
			err = errAt(t, "unexpected %q: one line has one rule; several sites are joined with or", p.src[t.pos:t.end])
		}
		if err != nil {
			*errs = append(*errs, err)
			p.toLine()
			continue
		}
		st.pos, st.end = from, p.toks[p.i-1].end
		out = append(out, st)
	}
}

func (p *parser) stmt(errs *[]error) (*stmt, error) {
	t := p.cur()
	if t.kind == tWord {
		switch t.text {
		case "if":
			p.next()
			return p.ifs(errs)
		case "const", "var", "fn":
			p.next()
			return p.define(t.text)
		}
	}
	st := &stmt{what: "rule"}
	if p.eat("!") {
		st.out = true
	}
	for {
		q, err := p.trigger()
		if err != nil {
			return nil, err
		}
		if st.parts = append(st.parts, q); !p.is(",") {
			break
		}
		if st.out {
			return nil, errAt(p.cur(), "! leaves out one site or group: write a line for each, or !(a.example|b.example)")
		}
		p.next()
	}
	a := p.cur()
	if !p.eat("->") {
		return st, nil
	}
	if st.out {
		return nil, errAt(t, "! leaves a site out and stands alone; for \"all but\" write not, as in not %s -> ...", strings.TrimSpace(p.src[t.end:a.pos]))
	}
	var err error
	st.do, err = p.actions()
	return st, err
}

// trigger is what starts a rule: on NAME(OF).
type trigger struct {
	name string
	of   *Node // nil: any
	tok  token
}

// part is one of the triggers of a line, with its condition.
type part struct {
	on   *trigger // nil: the one that goes without saying
	cond *Node    // nil: always
	tok  token
}

func (p *parser) trigger() (part, error) {
	q := part{tok: p.cur()}
	var err error
	if !p.eat("on") {
		q.cond, err = p.expr()
		return q, err
	}
	t := p.next()
	if t.kind != tWord || !nameRe.MatchString(t.text) {
		return q, errAt(t, "what starts the rule goes behind on, as in on lookup(example.com) -> ...")
	}
	q.on = &trigger{name: t.text, tok: t}
	if p.is("(") && p.cur().glued {
		if q.on.of, err = p.group(p.next(), ""); err != nil {
			return q, err
		}
	}
	if p.eat("and") {
		if q.cond, err = p.expr(); err != nil {
			return q, err
		}
	}
	if !p.is("->") && !p.is(",") {
		return q, errAt(p.cur(), "behind what starts the rule goes and with a condition, or -> with what to do")
	}
	return q, nil
}

func (p *parser) ifs(errs *[]error) (*stmt, error) {
	st := &stmt{what: "if"}
	var err error
	if st.target, err = p.expr(); err != nil {
		return nil, err
	}
	if !p.eat("{") {
		return nil, errAt(p.cur(), "a { goes behind the condition, as in if $away { ... }")
	}
	st.body = p.lines(true, errs)
	if !p.eat("else") {
		return st, nil
	}
	if p.eat("if") {
		in, err := p.ifs(errs)
		st.other = []*stmt{in}
		return st, err
	}
	if !p.eat("{") {
		return nil, errAt(p.cur(), "a { goes behind else")
	}
	st.other = p.lines(true, errs)
	return st, nil
}

func (p *parser) define(what string) (*stmt, error) {
	st := &stmt{what: what}
	t := p.next()
	if t.kind != tWord || !nameRe.MatchString(t.text) || reserved[t.text] {
		return nil, errAt(t, "a name has small letters, digits and _, as in %s my_sites", what)
	}
	st.name = t.text
	if what == "fn" {
		if !p.eat("(") {
			return nil, errAt(p.cur(), "a function has parentheses, as in fn below(name: site) = **.$name")
		}
		for !p.eat(")") {
			t := p.next()
			if n, _, _ := strings.Cut(t.text, ":"); t.kind != tWord || !nameRe.MatchString(n) || reserved[n] {
				return nil, errAt(t, "the name of a parameter goes here")
			}
			name, typ, ok := strings.Cut(t.text, ":")
			if ok && typ == "" {
				typ = p.next().text
			}
			q := param{name: name, typ: typ, tok: t}
			if samples[typ] == nil {
				return nil, errAt(t, "say what %s is, as in %s: site (%s)", name, name, typeNames)
			}
			if p.eat("=") {
				v, err := p.value()
				if err != nil {
					return nil, err
				}
				q.def = v
			}
			st.params = append(st.params, q)
			if !p.eat(",") && !p.is(")") {
				return nil, errAt(p.cur(), "expected , or )")
			}
		}
	}
	if !p.eat("=") {
		return nil, errAt(p.cur(), "expected = and what %s stands for", st.name)
	}
	var err error
	if p.eat("->") { // a function that is an action
		if what != "fn" {
			return nil, errAt(p.cur(), "actions go in a fn, as in fn quiet() = -> drop(reply: pretend)")
		}
		st.do, err = p.actions()
		return st, err
	}
	switch t := p.cur(); {
	case what == "var", t.kind == tString, p.is("["), p.is("true"), p.is("false"):
		st.target, err = p.value()
	case t.kind == tWord && !strings.ContainsAny(t.text, ".*?~$/:") && t.text[0] != '=' && t.text != "not" && p.toks[p.i+1].kind == tNewline && t.text[0] >= '0' && t.text[0] <= '9':
		st.target, err = p.value()
	default:
		st.target, err = p.expr()
	}
	return st, err
}

func (p *parser) actions() (out []*Do, err error) {
	for {
		t := p.next()
		if t.kind != tWord || !nameRe.MatchString(strings.TrimPrefix(t.text, "$")) {
			return nil, errAt(t, "an action goes behind ->, as in -> drop")
		}
		d := &Do{Name: t.text, tok: t}
		if p.is("(") {
			if d.Args, err = p.args(); err != nil {
				return nil, err
			}
		}
		if out = append(out, d); !p.eat(",") {
			return out, nil
		}
	}
}

func (p *parser) args() (out []Arg, err error) {
	p.next() // (
	for !p.eat(")") {
		var a Arg
		if t := p.cur(); t.kind == tWord {
			name, rest, ok := strings.Cut(t.text, ":")
			if _, addr := isAddress(t.text); ok && !addr && nameRe.MatchString(name) {
				a.Name = name
				if rest == "" {
					p.next()
				} else {
					q := &p.toks[p.i]
					q.text, q.pos = rest, t.end-len(rest)
				}
			}
		}
		if a.Value, err = p.expr(); err != nil {
			return nil, err
		}
		out = append(out, a)
		if !p.eat(",") && !p.is(")") {
			return nil, errAt(p.cur(), "expected , or )")
		}
	}
	return out, nil
}

// expr: and and or do not stand side by side without parentheses. What that
// means is a rule of grammar that people get wrong.
func (p *parser) expr() (*Node, error) {
	n, err := p.unary()
	if err != nil {
		return nil, err
	}
	for _, op := range []Op{OpAnd, OpOr} {
		if !p.is(string(op)) {
			continue
		}
		n = &Node{Op: op, Kids: []*Node{n}, tok: n.tok}
		for p.eat(string(op)) {
			k, err := p.unary()
			if err != nil {
				return nil, err
			}
			n.Kids = append(n.Kids, k)
		}
		break
	}
	if p.is("and") || p.is("or") {
		return nil, errAt(p.cur(), "and and or together need parentheses, as in (a.example or b.example) and port == 443")
	}
	return n, nil
}

func (p *parser) unary() (*Node, error) {
	t := p.cur()
	if p.is("!") {
		return nil, errAt(t, "inside a rule write not: ! only leaves a site out, at the start of a line")
	}
	if p.eat("not") {
		k, err := p.unary()
		return &Node{Op: OpNot, Kids: []*Node{k}, tok: t}, err
	}
	n, err := p.primary()
	if err != nil {
		return nil, err
	}
	op := p.cur()
	switch {
	case op.kind == tPunct && strings.Contains(" == != < <= > >= ", " "+op.text+" "), op.kind == tWord && (op.text == "contains" || op.text == "matches" || op.text == "in"):
	case op.kind == tPunct && op.text == "=":
		return nil, errAt(op, "write == to compare")
	default:
		return n, nil
	}
	p.next()
	v, err := p.value()
	return &Node{Op: OpCompare, Text: op.text, Kids: []*Node{n, v}, tok: t}, err
}

// value is what stands behind a comparison, or in a const or var.
func (p *parser) value() (*Node, error) {
	t := p.cur()
	if p.eat("[") {
		n := &Node{Op: OpList, tok: t}
		for !p.eat("]") {
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			if n.Kids = append(n.Kids, v); !p.eat(",") && !p.is("]") {
				return nil, errAt(p.cur(), "expected , or ]")
			}
		}
		return n, nil
	}
	if t.kind == tWord && t.text[0] != '$' && !p.nextIs("(") {
		p.next()
		if !wordRe.MatchString(t.text) {
			return nil, errAt(t, "%q needs quotation marks", t.text)
		}
		return &Node{Op: OpWord, Text: t.text, tok: t}, nil
	}
	return p.primary()
}

func (p *parser) nextIs(s string) bool {
	t := p.toks[min(p.i+1, len(p.toks)-1)]
	return t.kind == tPunct && t.text == s && t.glued
}

func (p *parser) primary() (*Node, error) {
	t := p.next()
	switch t.kind {
	case tString:
		return &Node{Op: OpText, Text: t.text, Fills: t.fills, tok: t}, nil
	case tRegex:
		return &Node{Op: OpRegex, Text: t.text, Fold: t.fold, tok: t}, nil
	case tNewline, tEOF:
		return nil, errAt(t, "something is missing at the end of the line")
	case tPunct:
		if t.text == "[" {
			p.i--
			return p.value()
		}
		if t.text != "(" {
			return nil, errAt(t, "unexpected %q", t.text)
		}
		return p.group(t, "")
	}
	if reserved[t.text] && t.text != "true" && t.text != "false" {
		return nil, errAt(t, "unexpected %q", t.text)
	}
	return p.word(t)
}

// group reads ( ... ): an expression, or names with | between them. What is
// glued to it counts for each: (a.com|b.com)/news, (www|api).example.com,
// example.(com|org). before is the text in front.
func (p *parser) group(t token, before string) (*Node, error) {
	if !p.names(before != "") {
		n, err := p.expr()
		if err != nil {
			return nil, err
		}
		if p.is("|") {
			return nil, errAt(p.cur(), "between | go only sites, as in (a.com|b.com): use or for the rest")
		}
		if !p.eat(")") {
			return nil, errAt(p.cur(), "a ) is missing")
		}
		if c := p.cur(); c.glued && c.kind == tWord {
			return nil, errAt(c, "a path or a name behind ) needs only sites in the parentheses, as in (a.com|b.com)/news")
		}
		return n, nil
	}
	var parts []token
	for {
		parts = append(parts, p.next())
		if p.eat(")") {
			break
		}
		p.next() // |
	}
	after := ""
	if c := p.cur(); c.glued && c.kind == tWord {
		if c.text[0] != '/' && c.text[0] != '.' {
			return nil, errAt(c, "behind ) goes a path, a dot or a space")
		}
		after = p.next().text
	}
	n := &Node{Op: OpOr, tok: t}
	for _, q := range parts {
		n.Kids = append(n.Kids, &Node{Op: OpSite, Text: before + q.text + after, tok: q})
	}
	if len(n.Kids) == 1 {
		return n.Kids[0], nil
	}
	return n, nil
}

// names: up to the ) stand only names and |, and there is a | (or one name
// is enough).
func (p *parser) names(one bool) bool {
	for i, bars := p.i, 0; ; i += 2 {
		if t := p.toks[i]; t.kind != tWord || t.text[0] == '$' || reserved[t.text] {
			return false
		}
		switch t := p.toks[i+1]; {
		case t.kind != tPunct:
			return false
		case t.text == ")":
			return one || bars > 0
		case t.text != "|":
			return false
		}
		bars++
	}
}

var asnRe = regexp.MustCompile(`^(?i:as)[0-9]+$`)

func (p *parser) word(t token) (*Node, error) {
	if c := p.cur(); c.text == "(" && c.glued && strings.HasSuffix(t.text, ".") {
		p.next()
		return p.group(t, t.text)
	}
	n := &Node{Text: t.text, tok: t}
	name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(t.text, "$"), "{"), "}")
	_, addr := isAddress(t.text)
	switch {
	case t.text[0] == '$' && nameRe.MatchString(name):
		n.Op, n.Text = OpRef, name
	case addr:
		n.Op = OpAddr
	case asnRe.MatchString(t.text):
		n.Op, n.Text = OpNet, strings.ToUpper(t.text)
	case strings.ContainsAny(t.text, ".*?~$=") && (t.text[0] < '0' || t.text[0] > '9' || !strings.Contains(t.text, "..")):
		n.Op = OpSite
	case nameRe.MatchString(t.text):
		n.Op = OpFact // the check says when there is no such fact
	default:
		n.Op = OpWord
	}
	if p.is("(") && p.cur().glued {
		if n.Op != OpFact && n.Op != OpRef {
			return nil, errAt(t, "%q is no function", t.text)
		}
		n.Op = OpFact
		var err error
		if n.Args, err = p.args(); err != nil {
			return nil, err
		}
	}
	return n, nil
}
