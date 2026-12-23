package daemon

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/irisariuan/snake-core/config"
)

// On phones the core's process holds the VPN, so a mistake (a panic) in
// one tunnel or one request must not end it. What recovers says so here.

// ErrMistake is what people are told about a panic; the log says where it
// was.
var ErrMistake = errors.New("something went wrong in Snake: see its log")

// Panicked names the functions that the panic came through, the innermost
// first. The deferred function that recovered calls it itself. It says
// where, not what: what was typed or visited stays out of the log.
func Panicked() string {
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

// caught makes a panic of the function that defers it that function's error,
// ErrMistake. what begins the line in the log.
func (d *Daemon) caught(what string, err *error) {
	if recover() != nil {
		d.logf("%s: a mistake in Snake: %s", what, Panicked())
		*err = ErrMistake
	}
}

// openAfter closes old (nil: none), the tunnel's earlier session, and
// opens it. A panic is this tunnel's error, as when its server refuses it:
// the policies' kill switch settings decide what happens to its traffic.
//
// What the tunnel libraries call from goroutines of their own (names,
// sockets) catches a panic itself: directResolver, protectOpenVPN, snakeyOptions and so on.
func (d *Daemon) openAfter(old running, t config.Tunnel) (tun running, err error) {
	defer d.caught("tunnel "+t.ID, &err)
	if old != nil {
		if err := d.closeOld(t.ID, old); err != nil {
			return nil, err
		}
	}
	return d.open(t)
}

// closeOld closes a tunnel's earlier session.
func (d *Daemon) closeOld(id string, old running) (err error) {
	defer d.caught("tunnel "+id, &err)
	old.Close()
	return nil
}
