//go:build unix && !linux && !(darwin && cgo && !ios)

package worker

import "errors"

// confine: macOS' sandbox needs cgo, and the others none that is made for them.
func confine(bool) error { return errors.New("there is no sandbox in this build") }

func prepare() {}
