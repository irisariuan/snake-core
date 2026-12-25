package extension

import (
	"slices"
	"strings"
	"testing"
)

func TestWishes(t *testing.T) {
	got, err := Wishes("\uFEFF// My filter\r\n\n// @storage\n  // @shared Ads icloud\r// @download list https://Example.com/a?b=1#c every 6h\u2028" +
		"// @network Example.com # the api\n// @network !my.example.com\n// @network =a.example.org\n// @network /^x\\d (a|b)\\./\n" +
		"// @message to Sorter\n// @message from reader\n// @name not ours\n// @storages neither\n// @storage\nlet a; // @network b.example\n// @network c.example\n")
	if err != nil {
		t.Fatal(err)
	}
	var doors []string
	for _, w := range got {
		doors = append(doors, w.Door)
	}
	want := []string{"storage", "shared ads icloud", "download list https://example.com/a?b=1 360", "network example.com", "except !my.example.com",
		"network =a.example.org", `network /^x\d (a|b)\./`, "to sorter", "from reader"}
	if !slices.Equal(doors, want) {
		t.Errorf("got  %q\nwant %q", doors, want)
	}
	if a := got[0].Area("My-Own"); a != "own/my-own" {
		t.Error(a)
	}
	if a := got[1].Area("x"); a != "icloud/shared/ads" || !InCloud(a) {
		t.Error(a)
	}
	if n := InCloud(Wish{Kind: WishShared, Name: "icloud"}.Area("x")); n {
		t.Error("the storage called icloud is in iCloud")
	}

	set := Reach(got)
	for name, want := range map[string]bool{"example.com": true, "api.example.com": true, "my.example.com": false, "a.my.example.com": false,
		"a.example.org": true, "b.a.example.org": false, "x1 a.net": true, "example.net": false, "": false} {
		if Reaches(set, name) != want {
			t.Errorf("reach %q is not %v", name, want)
		}
	}
	if Reaches(Reach(got[4:5]), "other.example") {
		t.Error("an exclusion alone opens the network")
	}
}

func TestWrongWishes(t *testing.T) {
	for line, want := range map[string]string{
		"@storage local":                                  "only icloud",
		"@shared":                                         "name the storage",
		"@shared a/b":                                     "only letters",
		"@shared a b":                                     "only icloud",
		"@network":                                        "name the sites",
		"@network com":                                    "top-level",
		"@network a.example, b.example":                   "invalid domain",
		"@network *.a.example, *.b.example":               "is not a rule",
		"@network drop:a.example":                         "without a command",
		"@network session:a.example":                      "without a command",
		"@network extension:x":                            "without a command",
		"@network redirect:a.example;to:b.example":        "without a command",
		"@network if:a.example;then:route:b.example":      "",
		"@network https://a.example/x":                    "without https://",
		"@download list http://a.example/ every 6h":       "only addresses with https",
		"@download list https://a.example/":               "write it as",
		"@download list https://a.example/ every 6m":      "from 1h",
		"@download list https://a.example/ every 0h":      "from 1h",
		"@download list https://a.example/ every 31d":     "from 1h",
		"@download list https://u:p@a.example/ every 6h":  "user name",
		"@download list https://a.example:8443/ every 6h": "usual port",
		"@download list https://192.168.1.1/ every 6h":    "not an address",
		"@download list https://[fe80::1]/ every 6h":      "not an address",
		"@download list https://127.1/ every 6h":          "no name of a site",
		"@download list https://0x7f000001/ every 6h":     "no name of a site",
		"@download list https://localhost/ every 6h":      "no name of a site",
		"@message sorter":                                 "write it as",
		"@message with sorter":                            "write it as",
	} {
		got, err := Wishes("//\n// " + line + "\n// @storage")
		if err == nil || err.Line != 2 || !strings.Contains(err.Message, want) {
			t.Errorf("%s: %+v", line, err)
		}
		if len(got) != 1 {
			t.Errorf("%s: %v", line, got)
		}
	}
	if _, err := Wishes("// @shared a\n// @shared A icloud"); err == nil || !strings.Contains(err.Message, "twice") {
		t.Error(err)
	}
	if _, err := Wishes("// @storage" + strings.Repeat("\n// @message to a", 100)); err != nil {
		t.Error(err)
	}
	many := ""
	for i := range 40 {
		many += "// @message to a" + strings.Repeat("a", i) + "\n"
	}
	if got, err := Wishes(many); err == nil || len(got) != wishesMost {
		t.Error(len(got), err)
	}
}
