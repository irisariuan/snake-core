package rules

import (
	"strings"
	"testing"
)

func TestAppSiteLines(t *testing.T) {
	apps := "app[tag=web;route=false]:/Applications/Safari.app\napp[tag=git]:name:git"
	r := Check(apps, Options{Mode: ModeApps, Cursor: -1})
	if r.Errors+r.Warnings != 0 || r.Lines[0].Kind != App {
		t.Errorf("apps: %+v", r.Lines)
	}
	for _, tc := range []struct{ line, kind, problem string }{
		{"app[tag=web]:youtube.com", Site, ""},
		{"app[tag=WEB]:cidr:192.0.2.0/24", Address, ""},
		{"app[tag=web]:192.0.2.1", Address, ""},
		{"app[tag=web]:asn:13335", ASN, "network numbers"},
		{"app:(name:curl):example.com # note", Site, ""},
		{"app[tag=nope]:example.com", Site, "no app has the tag"},
		{"app[tag=git]:example.com", Site, "write route=false"},
		{"app[tag=git]:!example.com", Site, ""},
		{"app[tag=web;route=false]:example.com", Site, "Apps box"},
		{"!app[tag=web]:example.com", Site, "before the site"},
		{"app[tag=web]:exa mple.com", Site, "domain"},
		{"app:name:curl", App, "Apps box"},
	} {
		r := Check(tc.line, Options{Mode: ModeSites, Cursor: -1, Apps: &apps})
		l := r.Lines[0]
		if got := l.Error + l.Warning; l.Kind != tc.kind || (tc.problem == "") != (got == "") || !strings.Contains(got, tc.problem) {
			t.Errorf("%s: kind %s, %q", tc.line, l.Kind, got)
		}
	}
	// Without the Apps box's text (an older app) a tag may be fine.
	if r := Check("app[tag=nope]:example.com", Options{Mode: ModeSites, Cursor: -1}); r.Errors != 0 {
		t.Errorf("%+v", r.Lines)
	}
	// Plain sites narrow the whole apps, so the warning would be wrong.
	if r := Check("app[tag=git]:example.com\nexample.org", Options{Mode: ModeSites, Cursor: -1, Apps: &apps}); r.Warnings != 0 {
		t.Errorf("%+v", r.Lines)
	}
	// dropbox.com is a site, not a drop rule.
	if r := Check("app[tag=git]:example.com\ndropbox.com", Options{Mode: ModeSites, Cursor: -1, Apps: &apps}); r.Warnings != 0 {
		t.Errorf("%+v", r.Lines)
	}
	if r := Check("app[tag=git]:dropbox.com", Options{Mode: ModeSites, Cursor: -1, Apps: &apps}); r.Warnings != 1 {
		t.Errorf("%+v", r.Lines)
	}
	if r := Check("app[tag=git]:example.com\n!example.org\ndrop:example.net", Options{Mode: ModeSites, Cursor: -1, Apps: &apps}); r.Warnings != 1 {
		t.Errorf("%+v", r.Lines)
	}
	for _, line := range []string{"!app[tag=a]:curl", "app[tag=a;route=x]:curl", "app[tag=a]:", "app[tag=a", "app:(name:curl):example.com"} {
		if r := Check(line, Options{Mode: ModeApps, Cursor: -1}); r.Errors != 1 {
			t.Errorf("%s: %+v", line, r.Lines)
		}
	}
	// One text for both.
	r = Check(apps+"\napp[tag=web]:youtube.com\napp[tag=x]:a.com", Options{Cursor: -1})
	if r.Errors != 1 || r.Lines[0].Kind != App || r.Lines[2].Kind != Site || r.Lines[3].Error == "" {
		t.Errorf("one text: %+v", r.Lines)
	}
}

func TestAppSiteParts(t *testing.T) {
	show := func(line, mode string) string {
		var b strings.Builder
		for _, p := range Check(line, Options{Mode: mode, Cursor: -1}).Lines[0].Parts {
			b.WriteString(p.Kind[:2] + "<" + line[p.Start:p.Start+p.Len] + ">")
		}
		return b.String()
	}
	for _, tc := range []struct{ line, mode, want string }{
		{"app[tag=web;route=false]:name:curl", ModeApps, "ke<app>op<[>ke<tag=>na<web>op<;>ke<route=>na<false>op<]>op<:>ke<name:>na<curl>"},
		{"app[tag=web]: *.a.com #x", ModeSites, "ke<app>op<[>ke<tag=>na<web>op<]>op<:>wi<*>do<.a.com>co< #x>"},
		{"app:(name:curl):cidr:192.0.2.0/24", ModeSites, "ke<app>op<:(>ke<name:>na<curl>op<):>ke<cidr:>nu<192.0.2.0/24>"},
	} {
		if got := show(tc.line, tc.mode); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.line, got, tc.want)
		}
	}
	// Half-written lines, cut anywhere, are coloured without a panic and
	// within the line.
	for _, full := range []string{"  !app[tag=wéb;route=false]:name:cürl", " app:(name:/^(a|b)$/):re:x #y", "app[tag=İK]:drop:x.com", "app:( ):"} {
		rs := []rune(full)
		for i := range rs {
			line := string(rs[:i+1])
			for _, mode := range []string{ModeAny, ModeApps, ModeSites} {
				for c := 0; c <= i+1; c++ {
					l := Check(line, Options{Mode: mode, Cursor: c}).Lines[0]
					for _, p := range l.Parts {
						if p.Start < 0 || p.Start+p.Len > i+1 {
							t.Fatalf("%q: part %+v", line, p)
						}
					}
				}
			}
		}
	}
}

func TestAppSiteComplete(t *testing.T) {
	apps := "app[tag=safari;route=false]:/Applications/Safari.app"
	rec := Recent{Names: []string{"video.example"}, Apps: []string{"/usr/bin/curl"}}
	for _, tc := range []struct{ text, mode, want string }{
		{"app[", ModeApps, "tag="}, {"app[", ModeApps, "route="}, {"app[", ModeSites, "tag="},
		{"app[tag=a;", ModeApps, "route="},
		{"app[tag=a;route=", ModeApps, "false]:"},
		{"app[tag=web", ModeApps, "web;route=false]:"},
		{"app[tag=s", ModeSites, "safari]:"},
		{"app[tag=a]:", ModeApps, "name:"},
		{"app[tag=safari]:vid", ModeSites, "video.example"},
		{"app[tag=safari]:", ModeSites, "cidr:"},
		{"app[tag=İK]:", ModeSites, "cidr:"},
		{"app:", ModeSites, "app:("},
		{"app:(na", ModeSites, "name:"},
		{"app:(name:c", ModeSites, "curl"},
		{"app:(name:curl):vid", ModeSites, "video.example"},
		{"ap", ModeSites, "app[tag="},
	} {
		c := Check(tc.text, Options{Mode: tc.mode, Cursor: len([]rune(tc.text)), Recent: rec, Apps: &apps}).Completion
		if c == nil || !has(texts(c), tc.want) {
			t.Errorf("%s (%s): %+v lacks %s", tc.text, tc.mode, c, tc.want)
		}
	}
	if c := Check("app[", Options{Mode: ModeSites, Cursor: 4}).Completion; has(texts(c), "route=") {
		t.Error("route= is for the Apps box")
	}
}
