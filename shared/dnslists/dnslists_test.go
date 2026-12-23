package dnslists

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestLists(t *testing.T) {
	for _, l := range [][]string{DoHDomains, CanaryDomains} {
		for _, n := range Active(l) {
			if n != strings.ToLower(n) || !strings.Contains(n, ".") || strings.ContainsAny(n, " /#*") {
				t.Errorf("%q is not a plain name", n)
			}
		}
	}
	for _, a := range Active(DoHAddresses) {
		if p, err := netip.ParsePrefix(a); err == nil && p == p.Masked() {
			continue
		}
		if _, err := netip.ParseAddr(a); err != nil {
			t.Errorf("%q is no address", a)
		}
	}
	if got := Active([]string{"# x", " a.b ", "", "#c.d"}); !slices.Equal(got, []string{"a.b"}) {
		t.Error(got)
	}
}
