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
	if err := Set([]string{name}, []Rule{{Name: name, Program: self, TCP: true, Ports: []int{40123, 40124}}}); err != nil {
		t.Fatal(err)
	}
	if out := show(name); !strings.Contains(out, "40123,40124") {
		t.Fatalf("rule not there:\n%s", out)
	}
	if err := Set([]string{name}, nil); err != nil {
		t.Fatal(err)
	}
	if out := show(name); strings.Contains(out, "40123") {
		t.Fatalf("rule still there:\n%s", out)
	}
}
