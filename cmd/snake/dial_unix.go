//go:build !windows

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

const defaultSocket = "/var/run/snake.sock"

func dialHelper(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// For the tests: a socket of the test's own, for the user running it.
func testSocket(dir string) string { return filepath.Join(dir, "s.sock") }
func testOwner() string            { return strconv.Itoa(os.Getuid()) }
