package mitm

import "testing"

func TestOwnCookie(t *testing.T) {
	for _, c := range [][3]string{
		{"a=1; domain=Example.com", "old.test", "a=1"},
		{"a=domain; Domain=example.com; HttpOnly", "new.example.com", "a=domain; Domain=example.com; HttpOnly"},
		{"a=1; Domain=tracker.test", "old.test", "a=1; Domain=tracker.test"},
	} {
		if got := ownCookie(c[0], c[1], "www.example.com"); got != c[2] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
}

func TestMoveOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://new.test":                  "https://[2001:db8::1]",
		"HTTPS://New.test:443/a?b#c":        "https://[2001:db8::1]/a?b#c",
		"https://new.test.evil/":            "https://new.test.evil/",
		"https://new.test:8443/":            "https://new.test:8443/",
		"https://user@new.test/":            "https://user@new.test/",
		"http://new.test/":                  "http://new.test/",
		"/new.test":                         "/new.test",
		"//new.test/x":                      "//[2001:db8::1]/x",
		"https://x.test/?https://new.test/": "https://x.test/?https://new.test/",
	} {
		got := []string{in}
		if moveOrigin(got, "new.test", "2001:db8::1"); got[0] != want {
			t.Errorf("%q: %q", in, got[0])
		}
	}
}

func TestSibling(t *testing.T) {
	for in, want := range map[string]string{"new.test": "www.new.test", "WWW.New.test": "new.test", "www.test": "", "192.0.2.1": "", "2001:db8::1": ""} {
		if got := sibling(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
