//go:build unix && !linux && !(darwin && cgo && !ios)

package worker

func confine() error { return nil }
