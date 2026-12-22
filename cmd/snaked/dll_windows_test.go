//go:build windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// A DLL in a folder of %PATH% is not loaded by its bare name.
func TestNoDLLFromPath(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(sys, "version.dll"))
	if err != nil {
		t.Fatal(err)
	}
	const name = "snaketestplanted.dll"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+";"+os.Getenv("PATH"))
	if h, err := syscall.LoadLibrary(name); err == nil {
		syscall.FreeLibrary(h)
		t.Error("a DLL planted in %PATH% was loaded")
	}
	// The file itself is fine, and Windows' own are still found.
	for _, p := range []string{filepath.Join(dir, name), "version.dll"} {
		h, err := syscall.LoadLibrary(p)
		if err != nil {
			t.Errorf("load %s: %v", p, err)
			continue
		}
		syscall.FreeLibrary(h)
	}
}
