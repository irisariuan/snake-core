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

// openAfter closes old (nil: none), the tunnel's earlier session, and
// opens it. A panic is this tunnel's error, as when its server refuses it:
// the policies' kill switch settings decide what happens to its traffic.
func (d *Daemon) openAfter(old running, t config.Tunnel) (tun running, err error) {
	defer func() {
		if recover() != nil {
			d.logf("tunnel %s: a mistake in Snake: %s", t.ID, Panicked())
			tun, err = nil, ErrMistake
		}
	}()
	if old != nil {
		old.Close()
	}
	return d.open(t)
}
