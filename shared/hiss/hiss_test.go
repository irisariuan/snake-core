package hiss

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/match"
	"github.com/irisariuan/snake-core/shared/sitelist"
)

func must(t *testing.T, src string, p *Place) *Set {
	t.Helper()
	s, errs := Compile(src, p)
	for _, e := range errs {
		x := e.(*Error)
		t.Errorf("%q: at %q: %v", src, src[x.Pos:min(x.End, len(src))], e)
	}
	return s
}

// The same rules in version 1 and 2 decide the same.
var pairs = [][2]string{
	{"video.example", "video.example"},
	{"=video.example", "=video.example"},
	{".video.example", ".video.example"},
	{"*.cdn.example", "*.cdn.example"},
	{"**.cdn.example", "**.cdn.example"},
	{"cdn-?.example.com", "cdn-?.example.com"},
	{"~ads", "~ads"},
	{`/^cdn\d+\./`, `/^cdn\d+\./`},
	{"video.example\n!bank.video.example", "video.example\n!bank.video.example"},
	{"drop:ads.example", "ads.example -> drop"},
	{"drop:or:(ads.example, track.example)", "(ads.example|track.example) -> drop"},
	{"drop:and:(~ads, not:ok.example)", "~ads and not ok.example -> drop"},
	{"drop:not:ok.example", "not ok.example -> drop"},
	{"drop[type=pretend]:ads.example", "ads.example -> drop(reply: pretend)"},
	{"drop[blockDNS=true]:ads.example", "ads.example -> drop(dns: true)"},
	{"redirect:old.example;to:new.example", "old.example -> redirect(new.example)"},
	{"video.example\ndrop:ads.video.example", "video.example\nads.video.example -> drop"},
	{"drop:~cdn\n!ok.example\n**.example.com", "~cdn -> drop\n!ok.example\n**.example.com"},
}

func TestSameAsVersion1(t *testing.T) {
	var names []string
	for _, base := range []string{"video.example", "cdn.example", "example.com", "ads.example", "track.example", "ok.example", "old.example", "ads.video.example", "bank.video.example", "ads.ok.example"} {
		for _, pre := range []string{"", "a.", "a.b.", "cdn-1.", "cdn7.", "my-ads.", "x"} {
			names = append(names, pre+base)
		}
	}
	for _, p := range pairs {
		old, errs := match.Compile(strings.Split(p[0], "\n"))
		if errs != nil {
			t.Fatal(errs)
		}
		s := must(t, p[1], Connections)
		for i, n := range names {
			for _, all := range [][]string{{n}, {n, names[(i*7+3)%len(names)]}} {
				want := "none"
				if r := old.MatchAny(all...); r.Excluded != "" {
					want = "out"
				} else if r.Drop {
					want = "drop"
				} else if _, ok := old.Redirect(all[0], netip.Addr{}); ok {
					want = "redirect"
				} else if r.Matched {
					want = "route"
				}
				names := all
				if strings.HasPrefix(p[0], "redirect") {
					names = all[:1] // a redirect goes by the name asked for alone
				}
				if got := says(s.Decide(&Case{Names: names})); got != want {
					t.Errorf("%q for %v: %s, version 1 says %s", p[1], all, got, want)
				}
			}
		}
	}
}

func says(d Decision) string {
	switch {
	case d.Left != nil:
		return "out"
	case d.One != nil && len(d.One.Do) > 0:
		return d.One.Do[0].Name
	}
	return "none"
}

// Every form of version 1 for interception has one in version 2.
var inside = [][2]string{
	{"example.com", "example.com"},
	{"!bank.example", "!bank.example"},
	{"drop:example.com/ads", "example.com/ads -> drop"},
	{"drop:example.com;text:secret", `example.com and anywhere contains "secret" -> drop`},
	{"drop[in=upload;part=headers]:example.com;text:secret", `example.com and request_headers contains "secret" -> drop`},
	{`record[regex=true]:example.com;text:id=\d+`, `example.com and anywhere matches /id=\d+/ -> record`},
	{"record:example.com;text:token", `example.com and anywhere contains "token" -> record`},
	{"replace:example.com;text:old;to:new", `example.com -> replace("old", "new")`},
	{"replace:*;text:old;to:new", `* -> replace("old", "new")`},
	{"remove:example.com;text:old", `example.com -> remove("old")`},
	{`fake[status=404]:example.com/api;body:"not here"`, `example.com/api -> fake("not here", status: 404)`},
	{`append:example.com;body:"<p>hi</p>"`, `example.com -> append("<p>hi</p>")`},
	{`header:example.com;set:"User-Agent: Test"`, `example.com -> set_header("User-Agent", "Test")`},
	{"header:example.com;delete:Cookie", `example.com -> remove_header("Cookie")`},
	{"slow[delay=2s;speed=50KB]:example.com/video", "example.com/video -> slow(delay: 2s, speed: 50KB)"},
	{"replace:example.com;field:user.name;to:Bob", `example.com -> set_field("user.name", "Bob")`},
	{"remove:example.com;field:ads", `example.com -> remove_field("ads")`},
	{"append:example.com;field:user.tags;value:new", `example.com -> append_field("user.tags", "new")`},
	{`drop[param="id=1"]:example.com`, `example.com and param("id") == "1" -> drop`},
	{`drop[respheader="Content-Type: text/html*"]:example.com`, `example.com and response_header("Content-Type") matches "text/html*" -> drop`},
	{"drop[method=GET,POST;status=4xx]:example.com", "example.com and method in [GET, POST] and status in 400..499 -> drop"},
	{"rewrite:example.com/v1;to:/v2", `example.com/v1 -> rewrite("/v2")`},
	{"extension:example.com;run:clean", `example.com -> run("clean")`},
	{"drop[app=curl]:example.com;text:secret", `example.com and app("curl") and anywhere contains "secret" -> drop`},
}

func TestInterceptionForms(t *testing.T) {
	for _, p := range inside {
		if _, err := sitelist.Read(p[0]); err != nil {
			t.Errorf("version 1 %q: %v", p[0], err)
		}
		must(t, p[1], Interception)
	}
}

const long = `
const web     = app("/Applications/Safari.app") or app("Google Chrome*")
const cdn     = (cdn.example|edge.example)
const limit   = 10m
var   guests  = false

fn ads_of(name: site, word: text = "ads") = **.$name and ~$word
fn quiet(time: duration) = -> drop(reply: pretend, for: $time)

ads_of(news.example) -> quiet($limit)
ads_of(shop.example, word: "promo") -> drop

switch.example -> set($guests, not $guests)
if $guests {
  bank.example -> drop
} else if $web and time in 22:00..07:00 {
  games.example
} else {
  $cdn and connected(video.example)
    -> route(for: 10m)
}
(www|api).shop.example/a -> drop   # a comment
shop.(example|test)
203.0.113.0/24
2001:db8::/32 -> drop
AS13335 and port == 443 -> drop
`

func TestLong(t *testing.T) {
	src := strings.Replace(long, "(www|api).shop.example/a", "(www|api).shop.example", 1)
	s := must(t, src, Connections)
	ask := func(open bool) func(string, map[string]*Node) (Value, bool) {
		return func(f string, in map[string]*Node) (Value, bool) {
			switch f {
			case "app":
				return Yes(in["name"].Value().Text == "Google Chrome*"), true
			case "time":
				return Value{Kind: Time, Num: 60}, true
			case "port":
				return Value{Kind: Number, Num: 443}, true
			case "connected":
				return Yes(open && in["to"].Site("a.video.example")), true
			}
			return Value{}, false
		}
	}
	for _, x := range []struct {
		name, addr, want string
		guests           bool
	}{
		{"my-ads.news.example", "", "drop", false},
		{"my-ads.shop.example", "", "route", false},
		{"promo.shop.example", "", "drop", false},
		{"bank.example", "", "drop", true},
		{"bank.example", "", "none", false},
		{"games.example", "", "route", false},
		{"games.example", "", "none", true},
		{"www.shop.example", "", "drop", false},
		{"shop.test", "", "route", false},
		{"", "203.0.113.7", "route", false},
		{"", "2001:db8::1", "drop", false},
		{"", "192.0.2.1", "none", false},
		{"", "198.51.100.1", "drop", false},
	} {
		c := &Case{Ask: ask(true), Var: func(string) (Value, bool) { return Yes(x.guests), true },
			Network: func(as string, a netip.Addr) bool { return as == "AS13335" && a.String() == "198.51.100.1" }}
		if x.name != "" {
			c.Names = []string{x.name}
		}
		if x.addr != "" {
			c.Addr = netip.MustParseAddr(x.addr)
		}
		if got := says(s.Decide(c)); got != x.want {
			t.Errorf("%+v: %s", x, got)
		}
	}
}

func TestStages(t *testing.T) {
	s := must(t, "(a.example|b.example)/x/*/y and method == POST -> drop\na.example -> fake(\"no\")", Interception)
	c := &Case{Names: []string{"b.example"}}
	if d := s.Decide(c); d.One != nil || len(d.Open) != 1 || d.Sure() {
		t.Errorf("before the request: %+v", d)
	}
	c.Path = "/x/1/y"
	method := "GET"
	c.Ask = func(string, map[string]*Node) (Value, bool) { return Value{Kind: Word, Text: method}, true }
	if d := s.Decide(c); d.One != nil || len(d.Open) != 0 {
		t.Errorf("GET: %+v", d)
	}
	method = "POST"
	if says(s.Decide(c)) != "drop" {
		t.Error("POST is not dropped")
	}
	c.Path = "/x/1/2/y"
	if says(s.Decide(c)) != "none" {
		t.Error("* crossed a /")
	}
}

func TestTriggers(t *testing.T) {
	s := must(t, `
var home = false
on connect(ads.example) and port == 443 -> drop
on connect(a.example|b.example) -> drop
on lookup(switch.example) -> set($home, not $home)
on lookup(cdn.example) -> route(for: 10m)
on join("Home") -> set($home, true)
on leave -> set($home, false)
!ok.cdn.example
video.example`, Connections)
	ask := func(f string, in map[string]*Node) (Value, bool) {
		if f == "network" {
			return Yes(in["name"].Value().Text == "Home"), true
		}
		return Value{Kind: Number, Num: 443}, true
	}
	for _, x := range [][3]string{{"", "ads.example", "drop"}, {"connect", "ads.example", "drop"}, {"lookup", "ads.example", "none"}, {"", "b.example", "drop"},
		{"", "switch.example", "none"}, {"lookup", "switch.example", "set"}, {"lookup", "a.cdn.example", "route"}, {"lookup", "ok.cdn.example", "out"}, {"", "cdn.example", "none"},
		{"join", "", "set"}, {"leave", "", "set"}, {"lookup", "video.example", "none"}, {"", "video.example", "route"}} {
		c := &Case{Trigger: x[0], Ask: ask}
		if x[1] != "" {
			c.Names = []string{x[1]}
		}
		d := s.Decide(c)
		got := says(d)
		if len(d.All) > 0 {
			got = d.All[0].Do[0].Name
		}
		if got != x[2] {
			t.Errorf("%v: %s", x, got)
		}
	}
	must(t, `on request(shop.example/api) and method == POST -> record`, Interception)
}

func TestSeveral(t *testing.T) {
	s := must(t, `
var n = false
ads.example, track.example and port == 443,
on lookup(cdn.example) -> drop(for: 10m), set($n, true)
on lookup(x.example), on lookup(~x.exa) -> set($n, not $n)
a.example, b.example`, Connections)
	c := &Case{Ask: func(string, map[string]*Node) (Value, bool) { return Value{Kind: Number, Num: 80}, true }}
	for _, x := range [][3]string{{"", "ads.example", "drop 1"}, {"", "track.example", "none 0"}, {"lookup", "cdn.example", "drop 1"}, {"", "cdn.example", "none 0"},
		{"lookup", "x.example", "none 1"}, {"", "b.example", "route 0"}} {
		c.Trigger, c.Names = x[0], []string{x[1]}
		d := s.Decide(c)
		if got := fmt.Sprint(says(d), " ", len(d.All)); got != x[2] {
			t.Errorf("%v: %s", x, got)
		}
	}
}

func TestTexts(t *testing.T) {
	s := must(t, `
const who  = "Ann"
const hi   = "Hello $who"
const cost = '$who\n'
var n = 1
fn both(a: text, b: text) = -> replace("$a", "$b")
a.example -> replace("$hi, ${who}!", "\$who \\ \"x\" $5 $")
b.example -> replace('C:\new\$who "x"', "$cost")
c.example -> both("$path", '$path')
d.example -> replace("$n of $url", "a\tb")
site("e.example/$who(1)") -> replace('', '')
f.example and request_url contains '/a*b' -> replace("\$path", "$path$cost")`, Interception)
	c := &Case{Var: func(string) (Value, bool) { return Value{Kind: Number, Num: 7}, true }}
	for i, want := range [][2]string{{"Hello Ann, Ann!", `$who \ "x" $5 $`}, {`C:\new\$who "x"`, `$who\n`}, {"/p", "$path"}, {"7 of /p", "a\tb"}, {"", ""}, {"$path", `/p$who\n`}} {
		for k := range want {
			got, ok := s.Text(s.Rules[i].Do[0].Args[k].Value, c, func(string) (string, bool) { return "/p", true })
			if got != want[k] || !ok {
				t.Errorf("%d %d: %q, not %q", i, k, got, want[k])
			}
		}
	}
	if _, ok := s.Text(s.Rules[2].Do[0].Args[0].Value, c, func(string) (string, bool) { return "", false }); ok {
		t.Error("an unknown path is taken as known")
	}
	for _, bad := range []string{`a.example -> fake("$nope")`, `a.example -> fake("$Nope")`, `a.example -> fake("\q")`, `a.example -> fake('it's')`, `a.example -> fake('a)`,
		"const a = \"$b\"\nconst b = \"$a\"\na.example -> fake(\"$a\")", `a.example and request_url == "$path" -> drop`, `const path = "x"`,
		`fn f(host: text) = -> fake("$host")`, "fn f(n: number) = -> fake(\"x\", status: $n)\na.example -> f(\"$path\")", `site("$path") -> drop`, `var v = "$path"`} {
		if s, errs := Compile(bad, Interception); len(errs) == 0 {
			t.Errorf("%q is taken: %d rules", bad, len(s.Rules))
		} else {
			t.Logf("%-60q %v", bad, errs[0])
		}
	}
	big := "const a = \"" + strings.Repeat("x", 100) + "\"\n"
	for i := 'b'; i < 'l'; i++ {
		big += fmt.Sprintf("const %c = \"%s\"\n", i, strings.Repeat("$"+string(i-1), 1)+strings.Repeat("${"+string(i-1)+"}", 20))
	}
	if _, errs := Compile(big+"a.example -> fake(\"$k\")", Interception); len(errs) == 0 {
		t.Error("a text without end is taken")
	}
}

func TestStars(t *testing.T) {
	policy := must(t, "video.example\n!bank.video.example\n~cdn and not ok.example -> drop\n**.net -> drop\n** -> route", Connections)
	mitm := must(t, "const mine = *\nfn only(s: site) = $s\nshop.example\nonly(*) -> record\n$mine and method == POST -> drop\n*/ads -> fake(\"\")\n!safe.shop.example", Interception)
	mitm.Also = []*Set{policy}
	for name, want := range map[string]int{"a.video.example": 1, "shop.example": 2, "my-cdn.org": 1, "a.net": 1, "other.example": 0, "ok.example": 0, "safe.shop.example": 0} {
		if d := mitm.Decide(&Case{Names: []string{name}, Path: "/"}); len(d.All) != want {
			t.Errorf("%s: %d rules, not %d", name, len(d.All), want)
		}
	}
	if says(mitm.Decide(&Case{Names: []string{"video.example"}, Path: "/ads/1"})) != "fake" {
		t.Error("*/ads")
	}
	every := must(t, "** -> drop", Connections)
	if says(every.Decide(&Case{Names: []string{"any.example"}})) != "drop" {
		t.Error("**")
	}
	for _, src := range []string{"const * = a.example", "var ** = true", "fn *() = a.example"} {
		if _, errs := Compile(src, Connections); len(errs) == 0 {
			t.Errorf("%q is taken", src)
		}
	}
}

func TestMistakes(t *testing.T) {
	for _, src := range []string{
		"block", "com", "ads.example ->", "ads.example -> blok", "a.example b.example", "!a.example -> drop", "a.example and !b.example -> drop",
		"method == POST -> drop(reply: maybe)", "/news -> drop", `a.example -> drop(reply: "pretend")`, "port == abc -> drop", "a.example -> drop(for: 10)",
		"const a = $b\nconst b = $a\n$a -> drop", "fn f(x: site) = f($x)\nf(a.example) -> drop", "$nope", "(a.example|port == 1) -> drop", "if a.example {\nb.example",
		"a.example -> replace(\"a\", \"b\")", `a.example:8080`, "a.example -> set($x, true)", "const drop = a.example", "const on = a.example", "on lookup a.example -> drop", "on lookup(a.example) -> drop", "on lookup(a.example)", "on nothing(a.example) -> drop", "on join(\"Home\") -> drop",
		"on lookup(192.0.2.1) -> drop(for: 1m)", "on connect(port == 1) -> drop", "on connect(a.example) or b.example -> drop", "on join(a.example) -> drop", "on connect(a.example) -> drop\na.example -> route", "on every(5m) -> drop", "!a.example, b.example", "a.example, port == 1 and port == 2 -> drop", "var v = false\na.example -> set($v, true), drop, redirect(b.example)", "a.example -> route, drop", "a.example,, b.example", "on join(\"x\"), a.example -> drop", `a.example and port = 1 -> drop`, "not a.example", "}",
		"a.example or b.example and port == 443 -> drop", "a.example and b.example -> drop", "a.example and not a.example -> drop", "port == 1 and port == 2 -> drop",
		"a.example -> drop\na.example -> route", "a.example -> drop, route", "fn f(x) = $x", "fn f(x: site) = $x\nf(\"text\") -> drop", "fn f(x: number) = **.$x and method == $x",
		"var v = false\na.example -> set($v, \"yes\")", "fn unused(x: text) = -> drop(for: $x)", "time == 5 -> drop",
	} {
		s, errs := Compile(src, Connections)
		if len(errs) == 0 {
			t.Errorf("%q is taken: %d rules", src, len(s.Rules))
			continue
		}
		t.Logf("%-50q %v", src, errs[0])
	}
}

func FuzzCompile(f *testing.F) {
	f.Add(long)
	for _, p := range append(pairs, inside...) {
		f.Add(p[1])
	}
	f.Fuzz(func(t *testing.T, src string) {
		s, _ := Compile(src, Interception)
		s.Decide(&Case{Names: []string{"a.example"}, Path: "/x"})
	})
}

func lists(n int) (old []string, text string) {
	for i := range n {
		old = append(old, fmt.Sprintf("drop:host%d.ads%d.example", i, i%997))
	}
	return old, strings.ReplaceAll(strings.Join(old, " -> drop\n"), "drop:", "") + " -> drop\n"
}

func BenchmarkCompile(b *testing.B) {
	old, text := lists(100_000)
	b.Run("v1", func(b *testing.B) {
		for b.Loop() {
			s, _ := match.Compile(old)
			s.MatchAny("x.example")
		}
	})
	b.Run("v2", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			Compile(text, Connections)
		}
	})
}

func BenchmarkDecide(b *testing.B) {
	old, text := lists(100_000)
	s1, _ := match.Compile(old)
	s2, errs := Compile(text, Connections)
	if len(errs) > 0 {
		b.Fatal(errs[0])
	}
	for _, n := range []string{"a.host5000.ads15.example", "www.other.example"} {
		b.Run("v1/"+n, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s1.MatchAny(n)
			}
		})
		c := &Case{Names: []string{n}}
		b.Run("v2/"+n, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s2.Decide(c)
			}
		})
	}
}
