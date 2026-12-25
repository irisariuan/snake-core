package sitelist

import (
	"errors"
	"testing"
)

func TestRewriteLines(t *testing.T) {
	for line, want := range map[string][2]string{
		"rewrite:a.test/v1;to:/v2":                              {"/v1", "/v2"},
		`Rewrite[method=GET;param="id=1"]:a.test/v1/;To:"/v2/"`: {"/v1", "/v2"},
		`rewrite:a.test/v1*;to:"/v2*" # why`:                    {"/v1*", "/v2*"},
		"rewrite:a.test/v1/*;to:/*":                             {"/v1/*", "/*"},
		"rewrite:a.test;to:/new":                                {"", "/new"},
		"rewrite:*/v1;to:/":                                     {"/v1", ""},
		"rewrite:a.test/v1;to:/%C3%A9":                          {"/v1", "/é"},
	} {
		l, err := Read(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		if r := l.Action.Rules[0]; len(l.Action.Rules) != 1 || r.Path != want[0] || *r.Into != want[1] || l.Warning != "" {
			t.Errorf("%s: %q %q %s", line, r.Path, *r.Into, l.Warning)
		}
	}
	for line, want := range map[string]error{
		"rewrite:a.test/v1": errPartRewrite, "rewrite:a.test/v1;text:/v2": errPartRewrite, "rewrite:a.test/v1;to:/v2;to:/v3": errRest,
		"rewrite:a.test/v1;to:": errToPath, "rewrite:a.test/v1;to:v2": errToPath, `rewrite:a.test/v1;to:"https://b.test/v2"`: errToPath, "rewrite:a.test/v1;to:/v2?a=1": errToPath,
		"rewrite:a.test/v1*;to:/v2": errToStar, "rewrite:a.test/v1;to:/v2*": errToStar, "rewrite:a.test/v1;to:/v1/": errToSame, "rewrite:a.test;to:/": errToSame,
		"rewrite:a.test/v1*/;to:/v2": errToStar, "rewrite:a.test/v1;to:/v2*/": errToStar, "rewrite:a.test/v1*;to:/*": errToStar, "rewrite:a.test/v1/*;to:/v2*": errToStar,
		"rewrite:a.test/v1;to:/a%2Fb": errToPath, "rewrite:a.test/v1;to://b.test": errToPath, "rewrite:a.test/v1;to:/../x": errToPath, "rewrite:a.test/v1;to:/a/%2e%2e/x": errToPath,
		"rewrite:a.test/v1*;to:/x/..*": errToPath, "rewrite:a.test/v1*;to:/.*": errToPath, "rewrite:a.test/v1;to:/a//": errToPath, "rewrite:a.test/v1%2F*;to:/v2*": errToStar,
		"rewrite:;to:/v2": errNoSite,
	} {
		if _, err := Read(line); !errors.Is(err, want) {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{"rewrite[status=404]:a.test/v1;to:/v2", "rewrite[in=upload]:a.test/v1;to:/v2", "!rewrite:a.test/v1;to:/v2"} {
		if _, err := Read(line); err == nil {
			t.Errorf("%s was taken", line)
		}
	}
}
