package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snake.log")
	w, err := fileLog(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.(*cappedLog).w.(*os.File).Close() })
	line := []byte(strings.Repeat("x", 999) + "\n")
	for range 3 * logLimit / len(line) {
		if n, err := w.Write(line); n != len(line) || err != nil {
			t.Fatal(n, err)
		}
	}
	now, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(path + ".old")
	if err != nil {
		t.Fatal(err)
	}
	if a, b := now.Size(), old.Size(); a > logLimit || b > logLimit || a+b < logLimit {
		t.Errorf("%d and %d bytes", a, b)
	}
}
