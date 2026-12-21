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
	// A folder only root may change (not /tmp, which anyone may).
	base, err := os.MkdirTemp("/var/lib", "snake-test")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if real, _ := filepath.EvalSymlinks(base); real != base {
		t.Skip("/var/lib is a link")
	}
	if _, ok := trusted(base); ok {
		t.Error("a folder is trusted as the program")
	}
	d := filepath.Join(base, "d")
	p := filepath.Join(d, "openvpn")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if real, ok := trusted(p); !ok || real != p {
		t.Fatalf("root-only file: got %q %v", real, ok)
	}

	// A link is followed and checked where it leads; the real path is
	// what runs.
	link := filepath.Join(base, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if real, ok := trusted(link); !ok || real != p {
		t.Errorf("link to root-only file: got %q %v", real, ok)
	}

	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted(p); ok {
		t.Error("file in a folder anyone may change is trusted")
	}
	if _, ok := trusted(link); ok {
		t.Error("link to a file in a folder anyone may change is trusted")
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted(p); ok {
		t.Error("group-writable file is trusted")
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted(p); ok {
		t.Error("file another user owns is trusted")
	}
}
