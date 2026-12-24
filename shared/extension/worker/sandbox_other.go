//go:build unix && !linux && !(darwin && cgo && !ios)

package worker

func confine(bool) error { return nil }
