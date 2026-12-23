package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/decide"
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
func caught(logf func(string, ...any), what string, err *error) {
	if recover() != nil {
		logf("%s: a mistake in Snake: %s", what, Panicked())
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
	defer caught(d.logf, "tunnel "+t.ID, &err)
	if old != nil {
		if err := d.closeOld(t.ID, old); err != nil {
			return nil, err
		}
	}
	return d.open(t)
}

// closeOld closes a tunnel's earlier session.
func (d *Daemon) closeOld(id string, old running) (err error) {
	defer caught(d.logf, "tunnel "+id, &err)
	old.Close()
	return nil
}

// compile and compileAll are replaced in tests.
var (
	compile    = decide.New
	compileAll = decide.Check
)

// check is cfg.Validate for a configuration about to be saved or used, and
// compiles its rules once: one that panics is ErrMistake here, before it is
// stored, where it would stop the next start too.
func check(cfg *config.Config, asn decide.ASNPrefixes, logf func(string, ...any)) (err error) {
	defer caught(logf, "checking the settings", &err)
	if err := cfg.Validate(); err != nil {
		return err
	}
	compileAll(cfg, asn)
	return nil
}

// load is config.Load for a start: a rule that panics is ErrMistake.
func load(path string, asn decide.ASNPrefixes, logf func(string, ...any)) (cfg *config.Config, err error) {
	defer caught(logf, "reading the settings", &err)
	if cfg, err = config.Load(path); err != nil {
		return nil, err
	}
	compileAll(cfg, asn)
	return cfg, nil
}

// refusedCode is the HTTP status for settings that were not taken.
func refusedCode(err error) int {
	if errors.Is(err, ErrMistake) {
		return http.StatusInternalServerError
	}
	return http.StatusBadRequest
}
