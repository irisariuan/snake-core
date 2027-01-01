package daemon

import (
	"errors"
	"net/http"

	"github.com/irisariuan/snake-core/mistake"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// See package mistake. What recovers in the helper says so here.
var (
	ErrMistake = mistake.Err
	Panicked   = mistake.Where
	caught     = mistake.Caught
)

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
// stored, where it would stop the next start too. path has the settings until now.
func check(cfg *config.Config, path string, asn decide.ASNPrefixes, logf func(string, ...any)) (err error) {
	defer caught(logf, "checking the settings", &err)
	if err := cfg.Validate(); err != nil {
		if was, no := config.Load(path); no != nil || cfg.ValidateAfter(was) != nil {
			return err
		}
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
