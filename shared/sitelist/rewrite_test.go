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
		"rewrite:a.test/a/*/b;to:/c/*/d":                        {"/a/*/b", "/c/*/d"},
		"rewrite:a.test/a/**/b/**;to:/c/**/*":                   {"/a/**/b/*", "/c/**/*"},
		"rewrite:a.test/a/*/b;to:/c":                            {"/a/*/b", "/c"},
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
	for line, want := range map[string][3]string{
		"rewrite:a.test/v1;to:b.test/v2":             {"b.test", "/v2", "a.test/v1 → b.test/v2"},
		"rewrite:a.test/v1;to:B.test./v1":            {"b.test", "/v1", "a.test/v1 → b.test/v1"},
		"rewrite:a.test;to:b.test":                   {"b.test", "", "a.test → b.test/"},
		"rewrite:a.test/v1*;to:b.test/v2*":           {"b.test", "/v2*", "a.test/v1* → b.test/v2*"},
		`rewrite:a.test/v1;to:"https://bücher.test"`: {"xn--bcher-kva.test", "", "a.test/v1 → xn--bcher-kva.test/"},
		"rewrite:a.test/v1;to:192.0.2.7/v2":          {"192.0.2.7", "/v2", "a.test/v1 → 192.0.2.7/v2"},
	} {
		l, err := Read(line)
		if err != nil {
			t.Errorf("%s: %v", line, err)
			continue
		}
		if r := l.Action.Rules[0]; r.Site != want[0] || *r.Into != want[1] || r.Name != want[2] {
			t.Errorf("%s: %q %q %q", line, r.Site, *r.Into, r.Name)
		}
	}
	for line, want := range map[string]error{
		"rewrite:a.test/v1": errPartRewrite, "rewrite:a.test/v1;text:/v2": errPartRewrite, "rewrite:a.test/v1;to:/v2;to:/v3": errRest,
		"rewrite:a.test/v1;to:": errToPath, "rewrite:a.test/v1;to:v2": errToSite, "rewrite:a.test/v1;to:new.html": errToSite, `rewrite:a.test/v1;to:"http://b.test/v2"`: errToSite,
		`rewrite:a.test/v1;to:"b.test:8443/v2"`: errToSite, "rewrite:a.test/v1;to:127.0.0.1/v2": errToSite, "rewrite:a.test/v1;to:*.b.test/v2": errToSite,
		"rewrite:a.test/v1;to:u@b.test/v2": errToSite, "rewrite:a.test/v1;to:b.test//v2": errToPath, "rewrite:a.test/v1;to:b.test?x": errToPath, "rewrite:a.test/v1*;to:b.test": errToStar,
		"rewrite:a.test/v1;to:/v2?a=1": errToPath,
		"rewrite:a.test/v1*;to:/v2":    errToStar, "rewrite:a.test/v1;to:/v2*": errToStar, "rewrite:a.test/v1;to:/v1/": errToSame, "rewrite:a.test;to:/": errToSame,
		"rewrite:a.test/v1*/;to:/v2": errToStar, "rewrite:a.test/v1;to:/v2*/": errToStar, "rewrite:a.test/v1*;to:/*": errToStar, "rewrite:a.test/v1/*;to:/v2*": errToStar,
		"rewrite:a.test/v1;to:/a%2Fb": errToPath, "rewrite:a.test/v1;to://b.test": errToPath, "rewrite:a.test/v1;to:/../x": errToPath, "rewrite:a.test/v1;to:/a/%2e%2e/x": errToPath,
		"rewrite:a.test/v1*;to:/x/..*": errToPath, "rewrite:a.test/v1*;to:/.*": errToPath, "rewrite:a.test/v1;to:/a//": errToPath, "rewrite:a.test/v1%2F*;to:/v2*": errToStar,
		"rewrite:;to:/v2": errNoSite, "rewrite:a.test/a/*/b;to:/**/b": errToStars, "rewrite:a.test/a/b;to:/*/b": errToStars, "rewrite:a.test/*/*/b;to:/*/b": errToStars,
		"rewrite:a.test/a%2F/*/b;to:/b": errToStar,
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
