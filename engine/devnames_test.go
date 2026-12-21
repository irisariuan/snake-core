package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/config"
)

// A device's lookups may not change how this computer's own connections
// are matched (a device can ask any resolver it likes).
func TestDeviceNamesStayWithDevices(t *testing.T) {
	e := &Engine{names: newNames(10), devNames: newNames(10)}
	a := netip.MustParseAddr("203.0.113.7")
	e.names.add(a, []string{"bank.example"}, time.Hour)
	e.devNames.add(a, []string{"blocked.example"}, time.Hour)
	if got := e.namesOf(config.App{Path: "/Applications/Safari.app"}, a); len(got) != 1 || got[0] != "bank.example" {
		t.Fatalf("this computer sees %v", got)
	}
	if got := e.namesOf(config.App{Device: "phone"}, a); len(got) != 1 || got[0] != "blocked.example" {
		t.Fatalf("a device sees %v", got)
	}
	b := netip.MustParseAddr("203.0.113.8")
	e.names.add(b, []string{"news.example"}, time.Hour)
	if got := e.namesOf(config.App{Device: "phone"}, b); len(got) != 1 || got[0] != "news.example" {
		t.Fatalf("a device falls back to this computer's names, got %v", got)
	}
}
