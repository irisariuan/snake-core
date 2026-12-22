package rules

import (
	"errors"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake/pkg/rulefile"
)

// LeftOutMax is how many of the lines left out ReadList tells about.
const LeftOutMax = 50

// Skipped is a line of a list that is no rule here (1-based).
type Skipped struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

// Imported is a rule list read from a file.
type Imported struct {
	List config.RuleList `json:"list"`
	// LeftOut are the first lines that could not be used, LeftOutCount
	// how many there are.
	LeftOut      []Skipped `json:"left_out"`
	LeftOutCount int       `json:"left_out_count"`
	// Converted lines came from another list format.
	Converted int `json:"converted"`
}

// ReadList reads the text of a rule list: the router's .rules files, and
// the common formats of block lists (AdBlock, hosts, dnsmasq). Lines
// that are no rules are left out. A text that is mostly that, such as a
// web page, is refused: it must not take the place of a good list.
func ReadList(text string) (Imported, error) {
	// What only policies on devices have, the router's reader does not
	// know: rules for one app and exclusions of addresses.
	lines := strings.Split(strings.TrimPrefix(text, "\uFEFF"), "\n")
	var own []string
	r := Imported{LeftOut: []Skipped{}}
	leave := func(n int, text string, msg string) {
		r.LeftOutCount++
		if len(text) > 200 {
			text = strings.ToValidUTF8(text[:200], "") + "…"
		}
		r.LeftOut = append(r.LeftOut, Skipped{Line: n, Text: text, Error: msg})
	}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if !config.IsAppSite(t) {
			if _, ok, err := config.ExcludedAddress(t); !ok || err != nil {
				continue
			}
		} else if _, scoped, err := config.SplitAppSites([]string{t}); err != nil {
			leave(i+1, t, err.Error())
			lines[i] = ""
			continue
		} else if scoped[0].Tag != "" {
			leave(i+1, t, "a list cannot use the tag of a policy's app")
			lines[i] = ""
			continue
		}
		own = append(own, t)
		lines[i] = ""
	}
	res := rulefile.Parse(strings.Join(lines, "\n"), true)
	for _, e := range res.Errors {
		leave(e.Line, strings.TrimSpace(e.Text), e.Message)
	}
	for _, e := range res.Warnings {
		leave(e.Line, strings.TrimSpace(e.Text), e.Message)
	}
	f := res.File
	r.Converted = res.Converted
	r.List = config.RuleList{Name: f.Name, Description: f.Description, Source: f.Source,
		Domains: append(f.Domains, own...), ASNs: f.ASNs, CIDRs: f.CIDRs}
	count := len(f.ASNs) + len(f.CIDRs)
	for _, d := range r.List.Domains {
		if !strings.HasPrefix(d, "#") {
			count++
		}
	}
	switch {
	case count == 0:
		return r, errors.New("there is no rule in it")
	case r.LeftOutCount > count:
		return r, errors.New("this does not look like a rule list: most of its lines are no rules")
	}
	slices.SortStableFunc(r.LeftOut, func(a, b Skipped) int { return a.Line - b.Line })
	r.LeftOut = r.LeftOut[:min(len(r.LeftOut), LeftOutMax)]
	return r, nil
}

// ListText is a rule list as the text of a .rules file, which the router
// reads as well.
func ListText(l config.RuleList) string {
	return rulefile.Format(rulefile.File{Name: l.Name, Description: l.Description, Source: l.Source,
		Domains: l.Domains, ASNs: l.ASNs, CIDRs: l.CIDRs})
}
