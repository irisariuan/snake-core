package inbound

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSetAndRemove(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an administrator")
	}
	sys, _ := windows.GetSystemDirectory()
	show := func(name string) string {
		out, _ := exec.Command(filepath.Join(sys, "netsh.exe"), "advfirewall", "firewall", "show", "rule", "name="+name).CombinedOutput()
		return string(out)
	}
	self, _ := os.Executable()
	name := "Snake test rule"
	if err := Set([]string{name}, []Rule{{Name: name, Program: self, TCP: true, Ports: []int{40123, 40124}, RemoteIP: "LocalSubnet"}}); err != nil {
		t.Fatal(err)
	}
	if out := show(name); !strings.Contains(out, "40123,40124") || !Has(name) {
		t.Fatalf("rule not there:\n%s", out)
	}
	if err := Set([]string{name}, []Rule{{Name: name, Program: self, Any: true, RemoteIP: "10.77.0.0/24", LocalIP: "1.0.0.0-9.255.255.255,198.18.0.2"}}); err != nil {
		t.Fatal(err)
	}
	if out := show(name); !strings.Contains(out, "10.77.0.0/24") || !strings.Contains(out, "1.0.0.0-9.255.255.255") || !strings.Contains(out, "198.18.0.2") || strings.Contains(out, "40123") {
		t.Fatalf("rule for addresses not there:\n%s", out)
	}
	if err := Set([]string{name}, nil); err != nil {
		t.Fatal(err)
	}
	// netsh's words vary with the language: the rule is gone when
	// neither its name nor its ports are listed.
	if out := show(name); out == "" || Has(name) || strings.Contains(out, "40123") || strings.Contains(out, name) {
		t.Fatalf("rule still there:\n%s", out)
	}
}
