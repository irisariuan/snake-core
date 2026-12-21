package main

import "strings"

// older: version a is older than b (dotted numbers; text after a
// number, as in "2.7_rc1", is ignored). An unknown a is older.
func older(a, b string) bool {
	if a == "" {
		return true
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := leadingNumber(pa, i), leadingNumber(pb, i)
		if x != y {
			return x < y
		}
	}
	return false
}

func leadingNumber(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	n := 0
	for _, c := range parts[i] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}
