package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtensionCommand(t *testing.T) {
	dir := t.TempDir()
	code, tests := filepath.Join(dir, "a.js"), filepath.Join(dir, "a.test.js")
	os.WriteFile(code, []byte("CODE"), 0o600)
	try := func(answer string, args ...string) (out string, err error, all []string) {
		t.Run("", func(t *testing.T) { // Windows takes the name of the pipe once at a time
			calls := startLog(t, map[string]string{"POST /v1/extensions/test": answer})
			out, err = snake(t, append([]string{"extension", "test"}, args...)...)
			all = calls()
		})
		return out, err, all
	}
	if _, err, calls := try("{}", code); err == nil || len(calls) != 0 {
		t.Errorf("without tests: %v %q", err, calls)
	}
	os.WriteFile(tests, []byte("TESTS"), 0o600)
	out, err, calls := try(`{"tests":[{"name":"a\u001b","passed":true},{"name":"b","passed":false,"message":"no","line":3,"log":["said"]}]}`, code)
	if err == nil || err.Error() != "1 of 2 tests failed" || !strings.Contains(out, "ok    a?\nFAIL  b\n      line 3: no\n      | said\n") {
		t.Errorf("%v\n%s", err, out)
	}
	if len(calls) != 1 || calls[0] != `POST /v1/extensions/test {"code":"CODE","tests":"TESTS"}` {
		t.Errorf("%q", calls)
	}
	if out, err, _ := try(`{"tests":[{"name":"a","passed":true}]}`, code, tests); err != nil || !strings.Contains(out, "all tests passed (1)") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err, _ := try(`{"tests":[],"error":{"kind":"code","message":"bad","line":2},"in_code":true}`, code); err == nil || err.Error() != code+": line 2: bad" {
		t.Error(err)
	}
	if _, err := snake(t, "extension"); err == nil {
		t.Error("no file")
	}
}
