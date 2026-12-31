package rules

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The marks in RULES.md: the table or block behind one has examples, in a
// table those in the first column, or in the one named Example.
var (
	docMark = regexp.MustCompile(`^<!-- check: (policy|mitm)( soon| refused)? -->$`)
	docCode = regexp.MustCompile("`([^`]+)`")
)

type docExample struct {
	line        int
	text        string
	mitm        bool
	soon, wrong bool
}

func docExamples(doc string) (out []docExample) {
	lines := strings.Split(doc, "\n")
	for i := 0; i < len(lines); i++ {
		m := docMark.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		ex := docExample{mitm: m[1] == "mitm", soon: m[2] == " soon", wrong: m[2] == " refused"}
		for i++; i < len(lines) && lines[i] == ""; i++ {
		}
		if i < len(lines) && strings.HasPrefix(lines[i], "```") {
			from := i + 1
			for i++; i < len(lines) && lines[i] != "```"; i++ {
			}
			ex.line, ex.text = from+1, strings.Join(lines[from:i], "\n")
			out = append(out, ex)
			continue
		}
		col := 1
		for n := 0; i < len(lines) && strings.HasPrefix(lines[i], "|"); i, n = i+1, n+1 {
			cells := strings.Split(strings.ReplaceAll(lines[i], `\|`, "\x00"), "|") // \| is a | in a table
			for k := range cells {
				cells[k] = strings.ReplaceAll(cells[k], "\x00", "|")
			}
			if n == 0 {
				for k, c := range cells {
					if strings.TrimSpace(c) == "Example" {
						col = k
					}
				}
			}
			if n < 2 {
				continue
			}
			for _, c := range docCode.FindAllStringSubmatch(cells[col], -1) {
				ex.line, ex.text = i+1, c[1]
				out = append(out, ex)
			}
		}
	}
	return out
}

func readDoc(t *testing.T) string {
	b, err := os.ReadFile("../RULES.md")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// TestDocExamples: what RULES.md shows is read as it says.
func TestDocExamples(t *testing.T) {
	n := 0
	for _, ex := range docExamples(readDoc(t)) {
		if ex.soon {
			continue // not in Snake yet
		}
		n++
		o, text := Options{Cursor: -1}, ex.text
		if ex.mitm {
			o.Mode = ModeIntercept
		} else {
			text = "app[tag=web;route=false]:name:docs\n" + text // the tag that examples use
		}
		r := Check(text, o)
		if (r.Errors > 0) != ex.wrong {
			t.Errorf("RULES.md:%d: %q: %d errors %+v", ex.line, ex.text, r.Errors, r.Lines)
		}
		if !ex.wrong && r.Warnings > 0 && !ex.mitm {
			t.Errorf("RULES.md:%d: %q: %+v", ex.line, ex.text, r.Lines)
		}
	}
	if n < 60 {
		t.Errorf("only %d examples were found", n)
	}
}

// TestDocIsWhole: the commands and options that the editors suggest are in
// RULES.md. A new one is described there too.
func TestDocIsWhole(t *testing.T) {
	doc := readDoc(t)
	policy, mitm, ok := strings.Cut(doc, "\n## MITM rules\n")
	if !ok {
		t.Fatal("RULES.md has no part about MITM rules")
	}
	sites, _, _ := strings.Cut(policy, "\n### Addresses and networks\n") // both have them
	for _, c := range []struct{ mode, part, starts string }{
		{ModeSites, policy, " drop[ route[ session[ redirect[ drop[ttl=-1;"},
		{ModeAny, policy, "app[ app:children["},
		{ModeIntercept, sites + mitm, " drop[ record[ replace[ remove[ append[ header[ slow[ extension[ fake["},
	} {
		for _, start := range strings.Split(c.starts, " ") {
			got := Check(start, Options{Mode: c.mode, Cursor: len(start)}).Completion
			if got == nil {
				continue
			}
			for _, it := range got.Items {
				if it.Kind != "keyword" || strings.Contains(it.Text, "[") || it.Text == "**." {
					continue
				}
				if !strings.Contains(c.part, "`"+it.Text) && !strings.Contains(c.part, "`"+strings.TrimSuffix(it.Text, ":")+"[") {
					t.Errorf("RULES.md does not describe %q (%s)", it.Text, it.Detail)
				}
			}
		}
	}
}
