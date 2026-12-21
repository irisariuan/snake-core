//go:build !windows

package ovpnsrv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustedNeedsRootOnlyPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	if !trusted(sh) {
		t.Errorf("%s not trusted", sh)
	}
	d := t.TempDir()
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "openvpn")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if trusted(p) {
		t.Error("file in a folder anyone may change is trusted")
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, 1, 1); err != nil {
		t.Fatal(err)
	}
	if trusted(p) {
		t.Error("file another user owns is trusted")
	}
}
