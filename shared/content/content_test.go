package content

import (
	"bytes"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func rule(dir, where, pat, action, repl string, regex bool) Rule {
	return Rule{Direction: dir, Where: where, Pattern: pat, Regex: regex, Action: action, Replace: repl}
}

func compile(t testing.TB, rules []Rule) []*Rule {
	t.Helper()
	var out []*Rule
	for i, r := range rules {
		r.Index = i + 1
		c, err := r.Compile()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// runChain feeds data in chunks of the given sizes through the rules.
func runChain(t *testing.T, rules []Rule, data string, chunk int) (string, map[int]int, error) {
	t.Helper()
	set := compile(t, rules)
	hits := map[int]int{}
	var out bytes.Buffer
	ch := newChain(set, func(r *Rule) { hits[r.Index]++ }, func(b []byte) error { out.Write(b); return nil })
	for i := 0; i < len(data); i += chunk {
		if err := ch.write([]byte(data[i:min(len(data), i+chunk)])); err != nil {
			return out.String(), hits, err
		}
	}
	err := ch.close()
	return out.String(), hits, err
}

// Whatever the chunk size, the result is that of matching the whole text.
func TestStreamMatchesAcrossChunks(t *testing.T) {
	text := strings.Repeat("lorem ipsum SECRET-12345 dolor sit amet; Secret-9 and more filler text. ", 300)
	rules := []Rule{
		rule("download", "body", "secret-", "record", "", false),
		rule("download", "body", `(?i)secret-(\d+)`, "replace", "[hidden $1]", true),
		rule("download", "body", "dolor", "replace", "DOLOR", false),
	}
	set := compile(t, rules)
	want := set[1].re.ReplaceAllString(text, "[hidden $1]")
	want = strings.ReplaceAll(want, "dolor", "DOLOR")
	for _, chunk := range []int{1, 2, 3, 7, 64, 255, 256, 257, 4095, 4096, 4097, 10000, len(text)} {
		got, hits, err := runChain(t, rules, text, chunk)
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		if got != want {
			t.Fatalf("chunk %d: output differs from matching the whole text (len %d, want %d)", chunk, len(got), len(want))
		}
		if hits[1] != 600 || hits[2] != 600 || hits[3] != 300 {
			t.Fatalf("chunk %d: hits %v, want 600, 600, 300", chunk, hits)
		}
	}
}

func TestStreamRandomChunks(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	text := strings.Repeat("abcabcab needle abc NEEDLE xx", 2000)
	rules := []Rule{rule("upload", "body", "needle", "replace", "pin", false)}
	want := strings.NewReplacer("needle", "pin", "NEEDLE", "pin").Replace(text)
	for round := 0; round < 20; round++ {
		set := compile(t, rules)
		var out bytes.Buffer
		ch := newChain(set, func(*Rule) {}, func(b []byte) error { out.Write(b); return nil })
		for i := 0; i < len(text); {
			n := 1 + rng.Intn(700)
			if err := ch.write([]byte(text[i:min(len(text), i+n)])); err != nil {
				t.Fatal(err)
			}
			i += n
		}
		if err := ch.close(); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Fatalf("round %d: output differs", round)
		}
	}
}

func TestStreamBlockAndLimit(t *testing.T) {
	out, hits, err := runChain(t, []Rule{rule("download", "body", "forbidden", "block", "", false)},
		strings.Repeat("x", 5000)+"FORBIDDEN"+strings.Repeat("y", 5000), 100)
	if err != ErrBlocked || hits[1] != 1 {
		t.Fatalf("err %v, hits %v", err, hits)
	}
	if strings.Contains(strings.ToLower(out), "forbidden") || strings.Contains(out, "y") {
		t.Error("the match or what follows it was passed on")
	}
	// Past the scan limit nothing is matched, and nothing is lost.
	text := strings.Repeat("a", ScanLimit+10) + "needle" + strings.Repeat("b", 100)
	got, hits, err := runChain(t, []Rule{rule("download", "body", "needle", "replace", "X", false)}, text, 8192)
	if err != nil || got != text || hits[1] != 0 {
		t.Fatalf("past the limit: err %v, hits %v, same %v", err, hits, got == text)
	}
}

func BenchmarkScanPlain(b *testing.B) {
	benchScan(b, rule("download", "body", "needle-in-haystack", "record", "", false))
}
func BenchmarkScanRegex(b *testing.B) {
	benchScan(b, rule("download", "body", `needle-[0-9]+`, "record", "", true))
}
func BenchmarkReplacePlain(b *testing.B) {
	benchScan(b, rule("download", "body", "ipsum", "replace", "IPSUM", false))
}

func benchScan(b *testing.B, r Rule) {
	text := []byte(strings.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor. ", 13000)[:1000000])
	set := compile(b, []Rule{r})
	b.SetBytes(int64(len(text)))
	for i := 0; i < b.N; i++ {
		ch := newChain(set, func(*Rule) {}, func([]byte) error { return nil })
		for j := 0; j < len(text); j += 16 << 10 {
			_ = ch.write(text[j:min(len(text), j+16<<10)])
		}
		_ = ch.close()
	}
}

func TestCompileRefuses(t *testing.T) {
	for _, r := range []Rule{{Pattern: ""}, {Pattern: "(", Regex: true}, {Pattern: "a*", Regex: true}} {
		if _, err := r.Compile(); err == nil {
			t.Errorf("%+v compiled", r)
		}
	}
}

func TestSites(t *testing.T) {
	sites := []string{"example.com/shop", "!example.com/shop/private", "*/api", "other.test/a*"}
	for _, c := range []struct {
		name, path string
		want       bool
	}{
		{"example.com", "/shop", true}, {"www.example.com", "/shop/cart", true}, {"example.com", "/shopping", false},
		{"example.com", "/shop/private/x", false}, {"notexample.com", "/shop", false}, {"any.test", "/api/1", true},
		{"other.test", "/abc", true}, {"other.test", "/b", false},
	} {
		if got := CoversPath(sites, c.name, c.path); got != c.want {
			t.Errorf("%s%s: %v", c.name, c.path, got)
		}
	}
	if !Covers(nil, "a.test") || !Covers(sites, "example.com") {
		t.Error("before the path is known")
	}
	if only := []string{"!bank.test"}; Covers(only, "www.bank.test") || !Covers(only, "a.test") {
		t.Error("only an exclusion")
	}
}

func TestEditURLAndHeaders(t *testing.T) {
	hits := 0
	hit := func(*Rule) { hits++ }
	u, _ := url.Parse("https://a.test/old/x?id=1&utm=2")
	rules := compile(t, []Rule{rule(Upload, URL, "/old", Replace, "/new", false), rule(Upload, URL, "&utm=[^&]*", Replace, "", true),
		// It may not leave the site, or make the address unusable.
		rule(Upload, URL, "https://a.test/", Replace, "nowhere:", false)})
	if EditURL(rules, u, "a.test", hit) || u.String() != "https://a.test/new/x?id=1" || hits != 3 {
		t.Errorf("%s, %d hits", u, hits)
	}
	if !EditURL(compile(t, []Rule{rule(Upload, URL, "ID=1", Block, "", false)}), u, "a.test", hit) {
		t.Error("not blocked")
	}
	h := http.Header{"X-Token": {"secret", "other"}, "Accept": {"text/html"}}
	rules = compile(t, []Rule{rule(Upload, Headers, "secret", Replace, "none", false),
		rule(Upload, Headers, "other", Replace, "a\r\nX-Evil: 1", false), rule(Upload, Headers, "accept", Replace, "x", false)})
	if EditHeaders(rules, h, hit) || strings.Join(HeaderLines(h), "|") != "accept: text/html|x-token: none|x-token: other" {
		t.Errorf("%q", HeaderLines(h))
	}
}

// Encodings this package does not know come from the caller, or the body
// passes untouched.
func TestMoreDecoders(t *testing.T) {
	h := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"Caesar"}}
	rules := compile(t, []Rule{rule(Download, Body, "hello", Replace, "bye", false)})
	hit := func(*Rule) {}
	if NewPlan(rules, h, false, nil, hit) != nil {
		t.Error("an unknown encoding is read")
	}
	more := func(encoding string, r io.Reader) io.ReadCloser {
		if encoding != "caesar" {
			return nil
		}
		return Lazy(func() (io.ReadCloser, error) {
			b, err := io.ReadAll(r)
			for i := range b {
				b[i]--
			}
			return io.NopCloser(bytes.NewReader(b)), err
		})
	}
	p := NewPlan(rules, h, true, more, hit)
	if p == nil || !p.Edits {
		t.Fatalf("%+v", p)
	}
	ended := 0
	body := p.Wrap(io.NopCloser(strings.NewReader("ifmmp")), "Caesar", func() { ended++ })
	b, err := io.ReadAll(body)
	body.Close()
	if got, ok := p.Captured(); string(b) != "bye" || err != nil || got != "bye" || !ok || ended != 1 {
		t.Errorf("%q %v, kept %q, ended %d times", b, err, got, ended)
	}
}

// A body that is not what its Content-Encoding says must not end the program.
func TestWrongEncoding(t *testing.T) {
	for _, enc := range []string{"gzip", "deflate"} {
		for _, text := range []string{"", "x", "plain text, not compressed"} {
			for _, action := range []string{"record", Replace, Block} {
				h := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {enc}}
				p := NewPlan(compile(t, []Rule{rule(Download, Body, "zzz", action, "", false)}), h, true, nil, func(*Rule) {})
				ended := 0
				body := p.Wrap(io.NopCloser(strings.NewReader(text)), enc, func() { ended++ })
				b, err := io.ReadAll(body)
				body.Close()
				if ended != 1 || action == "record" && (string(b) != text || err != nil) {
					t.Errorf("%s %q %s: %q, %v, ended %d times", enc, text, action, b, err, ended)
				}
			}
		}
	}
}

// An expression can match the empty text only next to something, which
// Compile does not see. Such matches count for nothing.
func TestEmptyMatches(t *testing.T) {
	for pattern, want := range map[string]string{`\b\d*`: "ab3 cd é- x", `\b\d*$`: "ab3 cd é12 x", `(?i)\bx*`: "ab3 cd é12 -"} {
		for _, chunk := range []int{1, 5, 100} {
			got, hits, err := runChain(t, []Rule{rule("download", "body", pattern, "replace", "-", true)}, "ab3 cd é12 x", chunk)
			if chunk == 100 && got != want || err != nil || hits[1] > 1 {
				t.Errorf("%s, %d at a time: %q, want %q, %d hits, %v", pattern, chunk, got, want, hits[1], err)
			}
		}
	}
}
