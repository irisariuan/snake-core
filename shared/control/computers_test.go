package control

import (
	"path/filepath"
	"strings"
	"testing"
)

// What a computer says about itself is kept with it, and only what is valid.
func TestLearn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computers.json")
	key, pin := strings.Repeat("A", 43)+"=", "sha256:"+strings.Repeat("A", 43)
	c, err := AddComputer(path, Computer{ID: "a", Name: "Flat", Pin: pin})
	if err != nil {
		t.Fatal(err)
	}
	k, err := ReadKnown([]byte(`{"version":"1","router":true,"router_key":"` + key + `","server_pin":"` + pin + `","system":"linux"}`))
	if want := (Known{System: "linux", Router: true, RouterKey: key, ServerPin: pin}); err != nil || k != want {
		t.Fatalf("read %+v %v, not %+v", k, err, want)
	}
	if err := Learn(path, c, k); err != nil {
		t.Fatal(err)
	}
	// Paired again: the same device.
	if c, err = AddComputer(path, Computer{Name: "Flat", Pin: pin}); err != nil || c.Known != k || c.ID != "a" {
		t.Errorf("again: %+v %v", c, err)
	}
	if bad, err := ReadKnown([]byte(`{"system":"<b>","router_key":"AAAA","server_pin":"x"}`)); err != nil || bad != (Known{}) {
		t.Errorf("not valid: %+v %v", bad, err)
	}
	if bad, _ := ReadKnown([]byte(`{"router_key":"` + strings.Repeat(`\n`, 1000) + key + `","server_pin":"` + pin + `\n"}`)); bad != (Known{}) {
		t.Errorf("with line breaks: %d letters", len(bad.RouterKey)+len(bad.ServerPin))
	}
	// Not at every state it sends.
	if err := Learn(path, c, Known{System: "darwin"}); err != nil {
		t.Error(err)
	}
	if got, _ := FindComputer(path, "a"); got.Known != k {
		t.Errorf("at once again: %+v", got.Known)
	}
	delete(learnedAt, "a")
	// Another one has its place by now.
	c.Pin = "sha256:other"
	if err := Learn(path, c, Known{}); err != ErrNoComputer {
		t.Errorf("another: %v", err)
	}
	if got, _ := FindComputer(path, "a"); got.Known != k || got.Public().RouterKey != key {
		t.Errorf("kept: %+v", got)
	}
}
