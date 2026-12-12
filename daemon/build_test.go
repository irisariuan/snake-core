package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuild(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	// SHA-256("abc"), FIPS 180-2 appendix B.1.
	if got, want := fileSum(p), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Errorf("fileSum = %s, want %s", got, want)
	}
	if fileSum(filepath.Join(t.TempDir(), "missing")) != "" {
		t.Error("a missing file must give no value")
	}
	if b := Build(); len(b) != 64 {
		t.Errorf("Build() = %q, want the hash of the test program", b)
	}
}
