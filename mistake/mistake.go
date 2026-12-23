// Package mistake turns a panic into an error. On phones the core's process
// holds the VPN, so a mistake in one tunnel or one request must not end it.
package mistake

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

// Err is what people are told about a panic; the log says where it was.
var Err = errors.New("something went wrong in Snake: see its log")

// Where names the functions that the panic came through, the innermost
// first. The deferred function that recovered calls it itself. It says
// where, not what: what was typed or visited stays out of the log.
func Where() string {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	var out []string
	for more := true; more && len(out) < 6; {
		var f runtime.Frame
		if f, more = frames.Next(); f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, fmt.Sprintf("%s:%d", filepath.Base(f.Function), f.Line))
		}
	}
	return strings.Join(out, ", ")
}

// Caught makes a panic of the function that defers it that function's error,
// Err. what begins the line in the log.
func Caught(logf func(string, ...any), what string, err *error) {
	if recover() != nil {
		logf("%s: a mistake in Snake: %s", what, Where())
		*err = Err
	}
}
