//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/Microsoft/go-winio"
)

// On Windows the helper's API is a named pipe.
const defaultSocket = `\\.\pipe\snake`

func dialHelper(ctx context.Context, path string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, path)
}

// For the tests: a pipe of the test's own. No owner: the tests run as
// an administrator, who may always use the pipe.
func testSocket(string) string { return fmt.Sprintf(`\\.\pipe\snake-test-%d`, os.Getpid()) }
func testOwner() string        { return "" }
