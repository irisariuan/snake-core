package rulefile

import (
	"github.com/irisariuan/snake-core/shared/match"
	"strings"
	"testing"
)

const sample = `# snake rules v1
@name Netflix
@description Netflix  streaming
@source https://example.com/netflix.rules

# core
netflix.com
NFLXVIDEO.net.
**.nflxvideo.net
/^ipv4-c\d+-.*\.oca\.nflxvideo\.net$/
~nflxso
!=ads.netflix.com
netflix.com
asn:AS2906
ASN: 40027
asn:2906
cidr:23.246.0.0/18
ip:198.38.96.1 # single host
`

func TestParseAndFormat(t *testing.T) {
	r := Parse(sample, false)
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %+v", r.Errors)
	}
	f := r.File
	if f.Name != "Netflix" || f.Description != "Netflix  streaming" || f.Source != "https://example.com/netflix.rules" {
		t.Fatalf("meta: %+v", f)
	}
	want := []string{"# core", "netflix.com", "nflxvideo.net", "**.nflxvideo.net", `/^ipv4-c\d+-.*\.oca\.nflxvideo\.net$/`, "~nflxso", "!=ads.netflix.com"}
	if strings.Join(f.Domains, "\n") != strings.Join(want, "\n") {
		t.Fatalf("domains:\n%s", strings.Join(f.Domains, "\n"))
	}
	if len(f.ASNs) != 2 || f.ASNs[0] != 2906 || f.ASNs[1] != 40027 {
		t.Fatalf("asns %v", f.ASNs)
	}
	if len(f.CIDRs) != 2 || f.CIDRs[1] != "198.38.96.1" {
		t.Fatalf("cidrs %v", f.CIDRs)
	}
	// Round trip: Format then Parse yields the same file.
	out := Format(f)
	if !strings.HasPrefix(out, Header+"\n@name Netflix\n@description Netflix streaming\n") {
		t.Fatalf("format:\n%s", out)
	}
	r2 := Parse(out, false)
	if Format(r2.File) != out || len(r2.Errors) != 0 {
		t.Fatalf("round trip differs:\n%s\n---\n%s", out, Format(r2.File))
	}
}

func TestErrorsHaveLineNumbers(t *testing.T) {
	r := Parse("netflix.com\n\nbad domain\nasn:xyz\ncidr:300.1.1.1\n/bad(/\n@colour blue\n", false)
	lines := []int{}
	for _, e := range r.Errors {
		lines = append(lines, e.Line)
	}
	if len(lines) != 4 || lines[0] != 3 || lines[1] != 4 || lines[2] != 5 || lines[3] != 6 {
		t.Fatalf("errors: %+v", r.Errors)
	}
	if len(r.Warnings) != 1 || r.Warnings[0].Line != 7 {
		t.Fatalf("warnings: %+v", r.Warnings)
	}
}

func TestConvert(t *testing.T) {
	in := "! Title: some list\n||disneyplus.com^\n||bamgrid.com^$third-party\n0.0.0.0 ads.example.com tracker.example.com # x\n127.0.0.1 localhost\nserver=/dssott.com/starott.com/1.1.1.1\nipset=/hulu.com/SOMESET\n!=keep.example.com\n"
	r := Parse(in, true)
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %+v", r.Errors)
	}
	want := "disneyplus.com bamgrid.com =ads.example.com =tracker.example.com dssott.com starott.com hulu.com !=keep.example.com"
	if got := strings.Join(r.File.Domains, " "); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if r.Converted != 7 {
		t.Fatalf("converted = %d", r.Converted)
	}
	// Without convert, foreign lines are errors.
	if r := Parse("||disneyplus.com^\n", false); len(r.Errors) != 1 {
		t.Fatalf("expected error without convert: %+v", r)
	}
}

func TestDropRulesInFiles(t *testing.T) {
	r := Parse("@name Block\nnetflix.com\nDROP:ads.netflix.com\ndrop:asn:AS1234 # isp ads\ndrop:cidr:198.51.100.0/24\nasn:2906\n", false)
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %+v", r.Errors)
	}
	want := "netflix.com\ndrop:ads.netflix.com\ndrop:asn:1234\ndrop:cidr:198.51.100.0/24"
	if got := strings.Join(r.File.Domains, "\n"); got != want {
		t.Fatalf("domains:\n%s", got)
	}
	if len(r.File.ASNs) != 1 || r.File.ASNs[0] != 2906 {
		t.Fatalf("include ASNs must stay separate: %v", r.File.ASNs)
	}
	out := Format(r.File)
	if r2 := Parse(out, false); Format(r2.File) != out || len(r2.Errors) != 0 {
		t.Fatalf("round trip:\n%s", out)
	}
	if r := Parse("drop:asn:nope\n", false); len(r.Errors) != 1 || r.Errors[0].Line != 1 {
		t.Fatalf("bad drop asn: %+v", r.Errors)
	}
}

// A wrong drop: rule over several lines is an error, never a comment or a word.
func TestOpensDrop(t *testing.T) {
	for _, l := range []string{"!drop:or(", "!drop:!or:(", "drop:~or:(", "session:drop:or:(", "app[tag=x]:drop:or:(", "!drop [ttl=5m]:or(", "drop or:("} {
		if r := Parse(l+"\nb.example,\nc.example\n)", true); len(r.Errors) == 0 || r.Errors[0].Line != 1 || !match.OpensDrop(strings.SplitN(r.Errors[0].Text, "\n", 2)[0]) {
			t.Errorf("%q: %+v", l, r)
		}
	}
	for _, l := range []string{"! Drop: (old names", "drop:a.example (old", "dropbox.example (files", "drop:/(?=x)a/", "drop:re:a(b|c)", "drop:re:(ads|trk", "drop:re:(?:^|\\.)(ads", "drop:re:(?:a|\\()x"} {
		if match.OpensDrop(l) {
			t.Errorf("%q", l)
		}
	}
}

// Several names in one wildcard match nothing: the line is an error.
func TestSeveralWildcards(t *testing.T) {
	r := Parse("drop:*.a.example, *.b.example\n*.a.example *.b.example\nsession:*.a.example;\n*.c.example\ndrop:*.d-?.example # why", true)
	if len(r.Errors) != 3 || !strings.Contains(r.Errors[0].Message, "need or:") || !strings.Contains(r.Errors[1].Message, "is not a rule") || len(r.File.Domains) != 2 {
		t.Errorf("%+v", r)
	}
	if _, errs := match.Compile([]string{"drop:*.a.example, *.b.example"}); len(errs) != 0 {
		t.Errorf("a saved rule no longer loads: %v", errs)
	}
}

// One wrong name in a rule over several lines has the rule read as older
// versions did, with its names as one that matches nothing: say so.
func TestGluedNames(t *testing.T) {
	r := Parse("b.net\nroute:or:(\na.com\nlocalhost\nb.com\n)\n", false)
	if len(r.Errors) != 0 || len(r.File.Domains) != 2 {
		t.Fatalf("%+v", r)
	}
	if len(r.Warnings) != 1 || r.Warnings[0].Line != 2 || r.Warnings[0].Message == "" {
		t.Errorf("warnings: %+v", r.Warnings)
	}
	if r := Parse("route:or:(\na.com\nb.com\n)\n", false); len(r.Warnings) != 0 {
		t.Errorf("warnings of a right rule: %+v", r.Warnings)
	}
}

// What is no rule is not read as one for every name because its end is cut
// off. "*" and "**" by themselves are rules, and saved rules still load.
func TestStarsLeftOver(t *testing.T) {
	for _, l := range []string{"*/", "**/", "!*/", "drop:**/", "drop[ttl=5m]:*/ x", "*:before,", "**::after {", "*://*.example.com/*", "https://**", "||**^$script", "address=/**/",
		"/*\n * Title\n *\n */", "/**\n Title\n **\n */", "/*!\n\t*\n*/", "/*====\n *\n * # Part\n */", "! **", "!***", "! *"} {
		if r := Parse(l+"\na.example", true); len(r.File.Domains) != 1 || r.File.Domains[0] != "a.example" {
			t.Errorf("%q: %q", l, r.File.Domains)
		}
	}
	if r := Parse("**/", false); len(r.Errors) != 1 || r.Errors[0].Message != match.ErrStars {
		t.Errorf("typed: %+v", r)
	}
	for _, l := range []string{"*", "**", "!*", "!**", "drop:*", "drop[ttl=5m]:** # all", "session:**", "*.*", "*.b.example/x", "/ads.*/", "/*.js\n*", "/*-ad.\n*", "/* a */\n**"} {
		if r := Parse(l, true); len(r.File.Domains) != 1 {
			t.Errorf("%q: %+v", l, r)
		}
	}
	if _, errs := match.Compile([]string{"*/"}); len(errs) != 0 {
		t.Errorf("a saved rule no longer loads: %v", errs)
	}
}
