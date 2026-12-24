package buildversion

import (
	"runtime/debug"
	"testing"
)

func TestStampWins(t *testing.T) {
	defer func(old string) { Stamp = old }(Stamp)
	Stamp = "v1.2.3"
	if got := Get(); got != "v1.2.3" {
		t.Errorf("got %q, want the stamp", got)
	}
}

func TestFromSettings(t *testing.T) {
	rev := "b37dee1f0c5a9e2d4b6a8c0e1f2a3b4c5d6e7f80"
	for _, c := range []struct {
		name string
		in   []debug.BuildSetting
		want string
	}{
		{"none", nil, ""},
		{"clean", []debug.BuildSetting{{Key: "vcs.revision", Value: rev}, {Key: "vcs.modified", Value: "false"}}, "b37dee1"},
		{"dirty", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}, {Key: "vcs.revision", Value: rev}}, "b37dee1-dirty"},
		{"short", []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, "abc"},
		{"modified only", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}}, ""},
	} {
		if got := fromSettings(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
