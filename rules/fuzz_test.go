package rules

import (
	"strings"
	"testing"
	"unicode/utf16"
)

// Check runs at every key typed, on phones in the process that holds the
// VPN: no text may make it panic, and every part it colours is in its line.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		"session[ȺȺȺ]:a.example", "drop[ȺȺȺ]:", "drop[Ⱥ", "SESSION[İ]:x", "route[ȺȺȺ]:a.example",
		"if:a.example;then:drop[ȺȺ]:b.example;else:route[ttl=5m]:/x/", "app[tag=ȺȺ]:drop[Ⱥ]:x", "app:(name:Ⱥ):re:Ⱥ(",
		"drop:or:(\nȺ.example,\n!cİdr:Ⱥ\n)", "app:where:RE:Ⱥ", "app:children[Depth=2]:Ⱥ", "app:(children[depth=Ⱥ]:x):a.b", "app[tag=a]:Children[dİ", "!app[tag=Ⱥ]:children:nameK:Ⱥ", "asn:Ⱥ\ncidr:Ⱥ\nip:1.2.3.4/33",
		"\xff[\xff]:\xff", "drop[blockdns=", "redirect:Ⱥ;to:Ⱥ", "redirect[Ⱥ", "!redirect :;To :", "app[tag=x]:redirect:cidr:;to:[Ⱥ]", "redirect;to:x", "app:folder:/Ⱥ/**[Ⱥ",
	} {
		f.Add(s, len(s))
	}
	apps := "app[tag=Ⱥ]:name:foo"
	f.Fuzz(func(t *testing.T, text string, cursor int) {
		if len(text) > 2000 {
			return
		}
		lines := strings.Split(text, "\n")
		for _, mode := range []string{"", ModeApps, ModeSites} {
			for _, at := range []int{-1, cursor, len(text)} {
				r := Check(text, Options{Mode: mode, Apps: &apps, Cursor: at})
				for i, ln := range r.Lines {
					n := len(utf16.Encode([]rune(lines[i])))
					for _, p := range ln.Parts {
						if p.Start < 0 || p.Len < 0 || p.Start+p.Len > n {
							t.Fatalf("%q: part %+v outside of %q", text, p, lines[i])
						}
					}
				}
			}
		}
	})
}
