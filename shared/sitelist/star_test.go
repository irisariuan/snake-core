package sitelist

import "testing"

func TestUpgradeStars(t *testing.T) {
	for line, want := range map[string]string{
		"*": "**", " * ": " ** ", "* # all": "** # all", "**": "**", "!*": "!*", "*.com": "*.com", "": "", "# *": "# *",
		"drop:**": "drop:*", "drop:**/x": "drop:*/x", "drop: ** ;text:x": "drop: * ;text:x", "Record:**": "Record:*", "drop:https://**/x": "drop:https://*/x",
		`replace[in=upload;part=body]:**/a;text:"**";to:b`: `replace[in=upload;part=body]:*/a;text:"**";to:b`, `drop[param="a]:**"]:**/x`: `drop[param="a]:**"]:*/x`,
		`drop[param="a]:**/"]:a.test`: `drop[param="a]:**/"]:a.test`, "drop:** # x": "drop:* # x", "drop:*": "drop:*", "drop:*/a/**/b": "drop:*/a/**/b", "drop:**.com": "drop:**.com", "drop:!**": "drop:!**",
		"drop[param=a'b]:**/x": "drop[param=a'b]:*/x", "drop:https:// **/x": "drop:https:// */x", "drop:\u00a0**\u00a0;text:x": "drop:\u00a0*\u00a0;text:x", "\u00a0*": "\u00a0**", "drop:/**/": "drop:/**/",
		"drop[param=a[b]]:**/x": "drop[param=a[b]]:*/x", "route:**": "route:**",
	} {
		if l, err := Read(want); err == nil && l.Action != nil && want != line && !l.Action.Global {
			t.Errorf("%q still opens every site", want)
		}
		if got := UpgradeStars(line); got != want || NewStars(line) != (got != line) {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// "*" is every site that the policy's rules name, and what else the lines say
// wins.
func TestNamedSites(t *testing.T) {
	rules := []string{"example.com", "=one.test", "*.wild.test", "!not.example.com", "drop:ads.test", "if:asked.test;", "then:route:led.test;", "else:drop:gone.test", "session:kept.test",
		"redirect:old.test;to:new.test", "asn:1", "# a note", "(a|b).group.test", "route:and:(~x, not:x.no.test)"}
	l := CompileFor([]string{"*", "!bank.example.com", "own.test"}, rules)
	for site, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "bank.example.com": false, "not.example.com": false, "one.test": true, "a.one.test": false, "a.wild.test": true,
		"ads.test": false, "asked.test": false, "led.test": true, "gone.test": false, "kept.test": true, "old.test": true, "new.test": false, "own.test": true,
		"a.group.test": true, "c.group.test": false, "x.yes.org": true, "x.no.test": false, "other.org": false,
	} {
		if l.Covers(site) != want {
			t.Errorf("%s: %v", site, !want)
		}
	}
	if !l.Any() || CompileFor([]string{"*"}, nil).Any() || Compile(nil, []string{"*"}).Any() || CompileFor([]string{"*", "!re:("}, rules).Any() {
		t.Error("Any")
	}
	if l := CompileFor([]string{"drop:*/x", "drop:**/y"}, nil); !l.Covers("any.test") || !l.Actions[0].Global || l.Actions[1].Global {
		t.Error("** behind a command does not open every site")
	}
	if l := CompileFor([]string{"*", "not.example.com"}, rules); !l.Covers("not.example.com") {
		t.Error("a line for a site does not count")
	}
}
