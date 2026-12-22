package ovpn

import (
	"fmt"
	"testing"
)

func TestMasked(t *testing.T) {
	got := ""
	logf := masked(func(f string, a ...any) { got = fmt.Sprintf(f, a...) }, "al.ice")
	for in, want := range map[string]string{
		"Username: al.ice":             "Username: (user name)",
		"[al.ice al.ice] 100% malXice": "[(user name) (user name)] 100% malXice",
		"mal.ice al.ices":              "mal.ice al.ices",
	} {
		if logf("%s", in); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
