package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	docCall    = regexp.MustCompile("`((?:[A-Z]+ )?/v1/[^`]*)`")
	codeCall   = regexp.MustCompile(`Handle(?:Func)?\("((?:[A-Z]+ )?/v1/[^"]*)"`)
	codePath   = regexp.MustCompile(`r\.URL\.Path(?: == |, )"(/v1/[^"]*)"`)
	codeSwitch = regexp.MustCompile(`http\.Method(\w+) && r\.URL\.Path == "(/v1/[^"]*)"`)
	codeOnly   = regexp.MustCompile(`"([A-Z]+ /v1/[^"]*)"`)
	codeParts  = regexp.MustCompile(`route\("([A-Z]+) ([^"]*)"|HandleFunc\("([A-Z]+) "\+path(?:\+"([^"]*)")?|post\("([^"]*)"`)
)

// Every call of the API is in docs/API.md, and no other, with the mark C
// where a controller may use it.
func TestAPIDoc(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	files, _ := filepath.Glob("*.go")
	var calls []string
	for _, m := range codeSwitch.FindAllStringSubmatch(read("switch.go"), -1) {
		calls = append(calls, strings.ToUpper(m[1])+" "+m[2])
	}
	for _, f := range append(files, "../shared/control/api.go") {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, m := range codeCall.FindAllStringSubmatch(read(f), -1) {
			calls = append(calls, m[1])
		}
	}
	// Calls whose path the code puts together.
	for _, m := range codeParts.FindAllStringSubmatch(read("../shared/extension/keep/api.go"), -1) {
		calls = append(calls, m[1]+" /v1/extensions"+m[2])
	}
	for _, m := range codeParts.FindAllStringSubmatch(read("../shared/control/api.go"), -1) {
		calls = append(calls, m[3]+" /v1/server/pair"+m[4], m[3]+" /v1/control/pair"+m[4], m[3]+" /v1/sync/home/pair"+m[4], m[3]+" /v1/sync/key/give"+m[4])
	}
	for _, m := range codeParts.FindAllStringSubmatch(read("../shared/synchome/home.go"), -1) {
		calls = append(calls, m[3]+" /v1/sync/home"+m[4])
	}
	for _, m := range codeParts.FindAllStringSubmatch(read("follow.go"), -1) {
		if m[3] == "" {
			calls = append(calls, "POST /v1/follow"+m[5])
		}
	}
	_, list, ok := strings.Cut(read("control.go"), "return control.Only(h,")
	if !ok {
		t.Fatal("control.go: the calls of controllers are not where they were")
	}
	list, _, _ = strings.Cut(list, "\n}")
	var remote []string
	for _, m := range codeOnly.FindAllStringSubmatch(list, -1) {
		remote = append(remote, m[1])
	}

	described := map[string]bool{}
	for line := range strings.Lines(read("../docs/API.md")) {
		cells := strings.Split(line, "|")
		if len(cells) != 5 {
			continue
		}
		for _, m := range docCall.FindAllStringSubmatch(cells[1], -1) {
			described[m[1]] = true
			if !slices.Contains(calls, m[1]) {
				t.Errorf("docs/API.md describes %q, which is not there", m[1])
			}
			if marked := strings.TrimSpace(cells[2]) == "C"; marked != slices.Contains(remote, m[1]) {
				t.Errorf("docs/API.md: is %q open to controllers? The code says %v", m[1], !marked)
			}
		}
	}
	for _, m := range codePath.FindAllStringSubmatch(read("switch.go"), -1) {
		if !slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, m[1]) }) || !strings.Contains(read("../docs/API.md"), m[1]) {
			t.Errorf("docs/API.md does not describe %q, which switch.go answers", m[1])
		}
	}
	for _, c := range calls {
		if !described[c] {
			t.Errorf("docs/API.md does not describe %q", c)
		}
	}
}
