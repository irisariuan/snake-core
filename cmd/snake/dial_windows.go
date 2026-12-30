//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/Microsoft/go-winio"
)

// On Windows the helper's API is a named pipe.
const defaultSocket = `\\.\pipe\snake`

func dialHelper(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, path)
}

// For the tests: a pipe of the test's own. No owner: the tests run as
// an administrator, who may always use the pipe.
// The name of a pipe that was just closed can be taken for a moment, so each
// has the one of its folder.
func testSocket(dir string) string {
	return fmt.Sprintf(`\\.\pipe\snake-test-%d-%s`, os.Getpid(), filepath.Base(dir))
}
func testOwner() string { return "" }
