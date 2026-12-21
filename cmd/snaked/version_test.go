package main

import "testing"

func TestOlder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2.6.12", "2.7.10", true},
		{"2.7.10", "2.7.10", false},
		{"2.7.11", "2.7.10", false},
		{"2.10.0", "2.7.10", false},
		{"2.7", "2.7.10", true},
		{"2.7_rc1", "2.7.0", false},
		{"", "2.7.10", true},
	} {
		if got := older(c.a, c.b); got != c.want {
			t.Errorf("older(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
