package policysync

import (
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func inText(text string) []any {
	var out []any
	for _, l := range strings.Split(text, "\n") {
		out = append(out, l)
	}
	return out
}

// In version 2.1 the MITM rules are a part of the policy's text and of its lists. They wait
// for a yes if they say something else than before; the other rules count at once.
func TestOneTextWaits(t *testing.T) {
	const policy = "@rules 2.1\na.example\n@place mitm {\n  *\n}"
	const list = "@rules 2.1\nb.example\n@place mitm {\n  c.example -> record\n}"
	c := settings()
	c.RuleLists = []config.RuleList{{Name: "L", Domains: strings.Split(list, "\n")}}
	c.Policies = []config.Policy{{ID: 1, UID: "u", Name: "P", Exit: directID, Lists: []string{"L"}, Domains: strings.Split(policy, "\n")},
		{ID: 2, UID: "plain", Name: "Q", Exit: directID, Domains: strings.Split("@rules 2.1\na.example", "\n")}}
	first := roundOf(t, c, State{}, nil)
	if p := policyOf(t, first.Config, "u"); p.MITMHeld {
		t.Fatal("waits by itself")
	}
	for _, x := range []struct {
		name, uid, policy, list string
		waits                   bool
		uses                    string // while it waits
	}{
		{"a comment", "u", strings.Replace(policy, "a.example", "a.example # mine", 1), list, false, ""},
		{"a site for *", "u", strings.Replace(policy, "a.example", "a.example\nbank.example", 1), list, true, "a.example"},
		{"a rule", "u", strings.Replace(policy, "*", "*\n  c.example -> drop", 1), list, true, "a.example"},
		{"a rule in the list", "u", policy, strings.Replace(list, "record", "drop", 1), true, "record"},
		{"the first ones", "plain", policy, list, true, ""},
		{"none any more", "u", "@rules 2.1\na.example", "@rules 2.1\nb.example", false, ""},
	} {
		cloud := first.Doc.clone()
		cloud.Count++
		cloud.Lists[0]["domains"] = inText(x.list)
		for _, p := range cloud.Policies {
			if p["uid"] == x.uid {
				p["domains"] = inText(x.policy)
			}
		}
		now := roundOf(t, first.Config, first.Done, cloud).Config
		if err := now.Validate(); err != nil {
			t.Errorf("%s: %v", x.name, err)
			continue
		}
		p := policyOf(t, now, x.uid)
		if p.MITMHeld != x.waits {
			t.Errorf("%s: waits %v", x.name, p.MITMHeld)
		}
		if !slices.Equal(p.Domains, strings.Split(x.policy, "\n")) {
			t.Errorf("%s: its rules are %q", x.name, p.Domains)
		}
		use := strings.Join(now.LinesInUse(p), "\n")
		if x.waits && (x.uses == "" && use != "" || !strings.Contains(use, x.uses) || strings.Contains(use, "bank") || strings.Contains(use, "drop")) {
			t.Errorf("%s: in use meanwhile: %q", x.name, use)
		}
		// Back to what was agreed to: nothing waits.
		again := first.Doc.clone()
		again.Count += 2
		r := roundOf(t, first.Config, first.Done, cloud)
		if p := policyOf(t, roundOf(t, r.Config, r.Done, again).Config, x.uid); p.MITMHeld && x.name != "none any more" {
			t.Errorf("%s: waits though it is as before", x.name)
		}
	}
	// A device that said yes to all that comes in.
	c = first.Config
	c.MITM.AcceptIncoming = true
	cloud := first.Doc.clone()
	cloud.Count++
	for _, p := range cloud.Policies {
		p["domains"] = inText(strings.Replace(policy, "*", "**", 1))
	}
	if p := policyOf(t, roundOf(t, c, first.Done, cloud).Config, "u"); p.MITMHeld {
		t.Error("waits though all is accepted")
	}
}
