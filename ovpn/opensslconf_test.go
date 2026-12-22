//go:build openvpn3

package ovpn

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The OpenSSL linked into the helper reads no configuration file, which
// could make it load a library. On Linux it does (the system's own),
// which shows that the test can tell.
func TestNoOpenSSLConf(t *testing.T) {
	if os.Getenv("SNAKE_TEST_OPENSSL_CONF") != "" {
		if opensslConfRead() {
			os.Stdout.WriteString("conf read\n")
		} else {
			os.Stdout.WriteString("conf not read\n")
		}
		return
	}
	conf := filepath.Join(t.TempDir(), "openssl.cnf")
	text := "openssl_conf = init\n[init]\nalg_section = algs\n[algs]\ndefault_properties = fips=yes\n"
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoOpenSSLConf$")
	cmd.Env = append(os.Environ(), "SNAKE_TEST_OPENSSL_CONF=1", "OPENSSL_CONF="+conf)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := "conf not read\n"
	if runtime.GOOS == "linux" {
		want = "conf read\n"
	}
	if !strings.HasPrefix(string(out), want) {
		t.Fatalf("got %q, want %q", out, want)
	}
}
