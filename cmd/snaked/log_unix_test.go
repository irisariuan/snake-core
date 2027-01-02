//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snake.log")
	// A log from before, far too large, opened without O_APPEND.
	if err := os.WriteFile(path, []byte(strings.Repeat("old line\n", 2*logLimit/9)+"newest old line\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if other := filepath.Join(t.TempDir(), "other"); capLog(f, other) != nil {
		t.Error("another file is taken for the log")
	}
	w := capLog(f, path)
	if w == nil {
		t.Fatal("not taken for the log")
	}
	size := func(p string) int64 {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	if _, err := w.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	// What Go prints by itself goes to the same place.
	if _, err := f.WriteString("panic\n"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "first\npanic\n" {
		t.Fatalf("%d bytes: %.40q", len(b), b)
	}
	if b, _ := os.ReadFile(path + ".old"); len(b) != logLimit || !strings.HasSuffix(string(b), "newest old line\n") {
		t.Errorf("%d bytes of the old one", len(b))
	}
	line := []byte(strings.Repeat("x", 999) + "\n")
	for range 3 * logLimit / len(line) {
		if n, err := w.Write(line); n != len(line) || err != nil {
			t.Fatal(n, err)
		}
	}
	if a, b := size(path), size(path+".old"); a > logLimit+100 || b > logLimit || a+b < logLimit {
		t.Errorf("%d and %d bytes", a, b)
	}
}
