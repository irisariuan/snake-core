package content

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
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

// blocks is EditURL of rules that stay with the site.
func blocks(rules []*Rule, u *url.URL, host string, hit func(*Rule)) bool {
	_, blocked := EditURL(rules, u, host, hit)
	return blocked
}

func TestEditURLAndHeaders(t *testing.T) {
	hits := 0
	hit := func(*Rule) { hits++ }
	u, _ := url.Parse("https://a.test/old/x?id=1&utm=2")
	rules := compile(t, []Rule{rule(Upload, URL, "/old", Replace, "/new", false), rule(Upload, URL, "&utm=[^&]*", Replace, "", true),
		// It may not leave the site, or make the address unusable.
		rule(Upload, URL, "https://a.test/", Replace, "nowhere:", false)})
	if blocks(rules, u, "a.test", hit) || u.String() != "https://a.test/new/x?id=1" || hits != 3 {
		t.Errorf("%s, %d hits", u, hits)
	}
	if !blocks(compile(t, []Rule{rule(Upload, URL, "ID=1", Block, "", false)}), u, "a.test", hit) {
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

// A block rule keeps what it matches from the receiver, wherever in the body
// it is and however the body arrives.
func TestBlockedBodies(t *testing.T) {
	filler := strings.Repeat("nothing to see here. ", 5000)
	mixed := []Rule{rule(Download, Body, "to see", "record", "", false), rule(Download, Body, "classified", Block, "", false)}
	for name, text := range map[string]string{
		"short":           "this is classified material",
		"at the end":      filler + "this is classified",
		"near the end":    filler + "classified" + strings.Repeat("x", 100),
		"below the limit": strings.Repeat("x", ScanLimit-10) + "Classified" + filler,
	} {
		for _, rules := range [][]Rule{{rule(Download, Body, "classified", Block, "", false)}, {rule(Download, Body, "(?i)class[a-z]+", Block, "", true)}, mixed} {
			for _, enc := range []string{"", "gzip"} {
				for _, size := range []int{1, 4000, 1 << 21} {
					if size == 1 && len(text) > 1000 {
						continue
					}
					raw := []byte(text)
					h := http.Header{"Content-Type": {"text/plain"}}
					if enc != "" {
						var b bytes.Buffer
						w := gzip.NewWriter(&b)
						w.Write(raw)
						w.Close()
						raw = b.Bytes()
						h.Set("Content-Encoding", enc)
					}
					hits := map[string]int{}
					p := NewPlan(compile(t, rules), h, false, nil, func(r *Rule) { hits[r.Action]++ })
					body := p.Wrap(io.NopCloser(inParts{bytes.NewReader(raw), size}), enc, func() {})
					b, err := io.ReadAll(body)
					body.Close()
					if err != ErrBlocked || strings.Contains(strings.ToLower(string(b)), "class") || hits[Block] != 1 {
						t.Errorf("%s, %q, %q, %d at a time: %v, %d bytes, hits %v", name, rules[len(rules)-1].Pattern, enc, size, err, len(b), hits)
					}
				}
			}
		}
	}
}

// inParts returns at most n bytes per Read.
type inParts struct {
	r io.Reader
	n int
}

func (r inParts) Read(p []byte) (int, error) { return r.r.Read(p[:min(len(p), r.n)]) }

// A live stream is not kept waiting where nothing can match, and a body that
// only a block rule reads keeps its bytes and its headers.
func TestBlockRuleOnStream(t *testing.T) {
	h := http.Header{"Content-Type": {"text/event-stream"}}
	p := NewPlan(compile(t, []Rule{rule(Download, Body, "o[a-z]e", "record", "", true), rule(Download, Body, "Classified", Block, "", false),
		rule(Download, Body, "c[a-z]*i", "record", "", true)}), h, false, nil, func(*Rule) {})
	if p.Edits || p.Replaces {
		t.Fatalf("%+v", p)
	}
	pr, pw := io.Pipe()
	body := p.Wrap(pr, "", func() {})
	defer body.Close()
	buf := make([]byte, 100)
	for _, c := range []struct{ in, out string }{
		{"data: one\n\n", "data: one\n\n"}, {"in class", "in "}, {"ic\n", "classic\n"}} {
		go pw.Write([]byte(c.in))
		if n, err := body.Read(buf); string(buf[:n]) != c.out || err != nil {
			t.Fatalf("%q: got %q, %v", c.in, buf[:n], err)
		}
	}
	go func() {
		pw.Write([]byte("CLASSI"))
		pw.Write([]byte("fied"))
	}()
	if n, err := body.Read(buf); n != 0 || err != ErrBlocked {
		t.Fatalf("got %q, %v", buf[:n], err)
	}
	h.Set("Content-Encoding", "gzip")
	if p := NewPlan(p.rules, h, false, nil, func(*Rule) {}); !p.Edits || p.Replaces {
		t.Errorf("compressed: %+v", p)
	}
	p = NewPlan(p.rules, h, false, nil, func(*Rule) {})
	h.Set("ETag", `"a"`)
	h.Set("Content-Length", "7")
	p.Headers(h)
	p.Headers(h)
	if h.Get("ETag") != `W/"a"` || len(h) != 2 {
		t.Error(h)
	}
}

// Patterns that overlap themselves are found as in the whole text.
func TestSelfOverlap(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for range 3000 {
		b := make([]byte, rng.Intn(40))
		for i := range b {
			b[i] = "aAbB"[rng.Intn(4)]
		}
		text := string(b)
		if rng.Intn(2) == 0 { // letters of several bytes, also in the other case
			text = strings.NewReplacer("A", "É", "b", "é", "B", []string{"K", "\u212a", "ſ", "\xc3"}[rng.Intn(4)]).Replace(text)
		}
		pat := []string{"aa", "aba", "abab", "aabaa", "b", "éa", "aé", "ésk", "ékK"}[rng.Intn(9)]
		re, _ := Regexp(pat, false)
		got, _, err := runChain(t, []Rule{rule("download", "body", pat, "replace", "-", false)}, text, 1+rng.Intn(6))
		if want := re.ReplaceAllString(text, "-"); got != want || err != nil {
			t.Fatalf("%q in %q: %q, want %q (%v)", pat, text, got, want, err)
		}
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
				if ended != 1 || (action == "record" || text == "") && (string(b) != text || err != nil) {
					t.Errorf("%s %q %s: %q, %v, ended %d times", enc, text, action, b, err, ended)
				}
			}
		}
	}
}

// What follows a gzip body is ignored, its further members are not, and an
// error of the body comes after all that arrived.
func TestUntidyBodies(t *testing.T) {
	zip := func(s string) string {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write([]byte(s))
		w.Close()
		return b.String()
	}
	h := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"gzip"}}
	read := func(raw string, end error, rules ...Rule) (string, error) {
		p := NewPlan(compile(t, rules), h, false, nil, func(*Rule) {})
		body := p.Wrap(io.NopCloser(io.MultiReader(strings.NewReader(raw), endsWith{end})), h.Get("Content-Encoding"), func() {})
		defer body.Close()
		b, err := io.ReadAll(body)
		return string(b), err
	}
	block := rule(Download, Body, "bad[0-9]", Block, "", true)
	for raw, want := range map[string]string{
		zip("one") + "\x00\x00\x00":             "one",
		zip("one") + strings.Repeat("junk", 99): "one",
		zip("one ") + zip("two"):                "one two",
	} {
		if got, err := read(raw, io.EOF, block); got != want || err != nil {
			t.Errorf("%q, %v, want %q", got, err, want)
		}
	}
	if got, err := read(zip("one ba")+zip("d7"), io.EOF, block); err != ErrBlocked {
		t.Errorf("across members: %q, %v", got, err)
	}
	for _, n := range []int{0, 1, 5, 10} { // cut in the next member, before its text
		for _, junk := range []string{zip("two")[:n], strings.Repeat("x", 5000+n)} {
			if got, err := read(zip("one ")+junk, io.ErrUnexpectedEOF, block); got != "one " || err != io.ErrUnexpectedEOF {
				t.Errorf("cut after %d: %q, %v", n, got, err)
			}
		}
	}
	// Each message a member of its own: none waits for the next one.
	pr, pw := io.Pipe()
	defer pw.Close()
	stream := NewPlan(compile(t, []Rule{rule(Download, Body, "bad", Block, "", false)}), h, false, nil, func(*Rule) {}).Wrap(pr, "gzip", func() {})
	defer stream.Close()
	for _, msg := range []string{"one", "two"} {
		go pw.Write([]byte(zip(msg)))
		b := make([]byte, 10)
		if n, err := stream.Read(b); string(b[:n]) != msg || err != nil {
			t.Fatalf("%q, %v, want %q", b[:n], err, msg)
		}
	}
	h.Del("Content-Encoding")
	if got, err := read("cut her", io.ErrUnexpectedEOF, block); got != "cut her" || err != io.ErrUnexpectedEOF {
		t.Errorf("cut: %q, %v", got, err)
	}
	if got, err := read("cut bad7", io.ErrUnexpectedEOF, block); got != "" || err != ErrBlocked {
		t.Errorf("cut, with a match: %q, %v", got, err)
	}
}

type endsWith struct{ err error }

func (e endsWith) Read([]byte) (int, error) { return 0, e.err }

func TestAsk(t *testing.T) {
	ask := func(action, method string, more ...string) string {
		req, _ := http.NewRequest(method, "https://a.example/", nil)
		req.Header = http.Header{"If-None-Match": {"x"}, "Accept-Encoding": {"gzip"}}
		for i := 0; i < len(more); i += 2 {
			req.Header.Set(more[i], more[i+1])
		}
		Ask(compile(t, []Rule{rule(Download, Body, "x", action, "", false)}), req)
		return strings.Join(HeaderLines(req.Header), "; ")
	}
	for _, c := range [][2]string{
		{ask("record", "GET", "Range", "bytes=5-"), "accept-encoding: gzip; if-none-match: x; range: bytes=5-"},
		{ask(Block, "GET"), "accept-encoding: gzip; if-none-match: x"},
		{ask(Block, "GET", "Range", "bytes=5-"), "accept-encoding: identity; if-none-match: x; range: bytes=5-"},
		{ask(Block, "GET", "Range", "bytes=0-5,7-9", "If-Range", "y"), "accept-encoding: gzip; if-none-match: x"},
		{ask(Replace, "GET", "Range", "bytes=5-"), "accept-encoding: identity; range: bytes=5-"},
		{ask(Replace, "PUT"), "accept-encoding: gzip; if-none-match: x"},
		{ask(Replace, "GET", "Sec-Fetch-Dest", "image"), "accept-encoding: gzip; if-none-match: x; sec-fetch-dest: image"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s, want %s", c[0], c[1])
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
	rules := compile(t, []Rule{rule(Upload, URL, `\b\d*`, Block, "", true)})
	u, _ := url.Parse("https://h.com/abc/x")
	if blocks(rules, u, "h.com", func(*Rule) {}) || EditHeaders(rules, http.Header{"X-A": {"foo bar"}}, func(*Rule) {}) {
		t.Error("nothing was blocked")
	}
	if u.Path = "/abc/12"; !blocks(rules, u, "h.com", func(*Rule) {}) {
		t.Error("a number was not blocked")
	}
}

// What comes before a blocked text still counts for the other rules.
func TestCountsBeforeBlock(t *testing.T) {
	for _, chunk := range []int{1, 7, 100} {
		_, hits, err := runChain(t, []Rule{rule("download", "body", `id-\d+`, "route", "", true), rule("download", "body", "forbidden", Block, "", false)},
			"id-1 id-2 and forbidden text", chunk)
		if err != ErrBlocked || hits[1] != 2 || hits[2] != 1 {
			t.Errorf("%d at a time: %v, hits %v", chunk, err, hits)
		}
	}
}

// An upload that stalls goes on after a while with all that comes.
func TestReadTextStalls(t *testing.T) {
	t.Parallel()
	pr, pw := io.Pipe()
	go func() { _, _ = io.WriteString(pw, "abc") }()
	start := time.Now()
	texts := Texts{Most: 1000, Space: noLimit{}}
	_, ok, rest, held, err := texts.Read(t.Context(), pr, http.Header{"Content-Type": {"text/plain"}}, 6, true)
	if d := time.Since(start); ok || held != 0 || err != ErrLate || d < textWait || d > 2*textWait {
		t.Errorf("%v %d %v after %v", ok, held, err, d)
	}
	go func() { _, _ = io.WriteString(pw, "def"); _ = pw.Close() }()
	if b, err := io.ReadAll(rest); err != nil || string(b) != "abcdef" {
		t.Errorf("%q %v", b, err)
	}
}

type noLimit struct{}

func (noLimit) Take(context.Context, int) error { return nil }
func (noLimit) Give(int)                        {}

type space struct{ ch chan struct{} } // of 10 pieces, whatever is asked for

func (s space) Take(ctx context.Context, n int) error {
	select {
	case s.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s space) Give(int) {}

// Waiting for room does not count as the body's own time, and is an error if
// there is none.
func TestReadTextSpace(t *testing.T) {
	t.Parallel()
	read := func(s Space) (bool, error) {
		pr, pw := io.Pipe()
		go func() {
			for range 4 {
				_, _ = io.WriteString(pw, strings.Repeat("x", 8<<10))
				time.Sleep(300 * time.Millisecond)
			}
			_ = pw.Close()
		}()
		_, ok, _, _, err := Texts{Most: 100 << 10, Space: s}.Read(t.Context(), pr, http.Header{"Content-Type": {"text/plain"}}, -1, false)
		return ok, err
	}
	s := space{make(chan struct{}, 1)}
	s.ch <- struct{}{}
	time.AfterFunc(textWait, func() { <-s.ch })
	if ok, err := read(s); !ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
	if ok, err := read(s); ok || err == nil {
		t.Errorf("%v %v", ok, err)
	}
}

func TestProtobufTypes(t *testing.T) {
	for mt, want := range map[string]bool{"application/protobuf": true, "Application/X-Protobuf; messageType=a.B": true, "application/grpc": true, "application/grpc-web+proto": true,
		"application/grpc-web-text+proto": true, "application/connect+proto": true, "application/proto": true, "application/vnd.a+protobuf": true,
		"application/grpc+json": false, "application/protobuf+json": false, "application/octet-stream": false, "text/x-protobuf": false, "": false} {
		if Protobuf(mt) != want || want && TextLike(mt) {
			t.Errorf("%q", mt)
		}
	}
}
