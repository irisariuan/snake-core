//go:build !windows

package main

import (
	"fmt"
	"os"
)

func lanDevices(string, []string) {
	fmt.Fprintln(os.Stderr, "lan-device: Windows only")
	os.Exit(2)
}

func devGet(string, string) {
	fmt.Fprintln(os.Stderr, "dev: Windows only")
	os.Exit(2)
}

func wfpDelete(string) {
	fmt.Fprintln(os.Stderr, "wfp-delete: Windows only")
	os.Exit(2)
}
