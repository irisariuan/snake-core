package config

import (
	"slices"
	"testing"
)

func TestMITMDomains(t *testing.T) {
	c := Default()
	c.MITM.Domains = []string{" Example.com ", "*.example.com", "https://shop.test/cart", "! Bank.example.com.", "", "*"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "shop.test", "!bank.example.com", "*"}; !slices.Equal(c.MITM.Domains, want) {
		t.Fatalf("%q", c.MITM.Domains)
	}
	c.MITM.Domains = c.MITM.Domains[:3]
	for name, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "notexample.com": false, "com": false, "shop.test": true,
		"bank.example.com": false, "a.bank.example.com": false, "mybank.example.com": true, "other.test": false,
	} {
		if c.MITM.Covers(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	for _, bad := range []string{"!", "!*", "a b", "faß.de", "ex*mple.com", "example.com:8443"} {
		c.MITM.Domains = []string{bad}
		if c.Validate() == nil {
			t.Errorf("%q was taken as %q", bad, c.MITM.Domains)
		}
	}
}
