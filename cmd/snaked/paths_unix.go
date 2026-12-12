//go:build !windows

package main

import "os"

const defaultSocket = "/var/run/snake.sock"

func defaultConfig() string { return "/etc/snake/client.json" }

func removeSocket(path string) { os.Remove(path) }

// runService: only Windows starts the helper through a service manager
// that it has to answer.
func runService(options) (bool, error) { return false, nil }
