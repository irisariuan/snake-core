//go:build !windows

package inbound

func set([]string, []Rule) error { return nil }

func has(string) bool { return false }
