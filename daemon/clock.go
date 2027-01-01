package daemon

import (
	"context"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// Rules that start by the clock (on time(22:00) in version 2 of the rules).

const (
	clockEvery = 2 * time.Second
	// clockSlept: so long between two looks, the device slept. Rules may ask on
	// which network it woke, so they wait for clockSettles, and up to clockWaits
	// while the device looks for that. A clock that is put back by less than
	// clockBack waits until it is where it was.
	clockSlept   = 10 * time.Second
	clockSettles = 10 * time.Second
	clockWaits   = time.Minute
	clockBack    = 10 * time.Minute
	clockAgain   = 30 * time.Second
	zoneEvery    = time.Minute
)

// WatchClock carries out rules that start by the clock, and follows the time zone
// of the system.
func (d *Daemon) WatchClock(ctx context.Context) {
	tick := time.NewTicker(clockEvery)
	defer tick.Stop()
	w := clockWatch{from: d.eng.Now()}
	w.last = w.from
	var zone zoneFile
	var looked time.Time
	for {
		if now := time.Now(); now.Sub(looked) >= zoneEvery || w.woke {
			looked = now
			if z := zone.read(); z != nil {
				d.SetZone(z)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		some, looking := d.eng.Timed()
		if from, to, ok := w.look(d.eng.Now(), looking); ok && some {
			turns, profile := d.eng.Clock(from, to)
			w.wait(turns, profile)
		}
		if len(w.turns) == 0 || time.Now().Before(w.again) {
			continue
		}
		if err := d.turnPolicies(w.turns, w.profile); err != nil {
			d.logf("rules that start by the clock could not turn policies on or off, and try again: %v", err)
			w.again = time.Now().Add(clockAgain)
			continue
		}
		w.turns = nil
	}
}

// turnPolicies does all of them at once, in the profile (0: by their own
// switches): they count together, and tunnels that take long to open hold up none.
func (d *Daemon) turnPolicies(turns []decide.Turn, profile int) error {
	_, err := d.changeConfig(func() (*config.Config, error) {
		cfg, _, err := d.editable()
		if err != nil {
			return nil, err
		}
		var prof *config.Profile
		if profile != 0 {
			if prof, _ = cfg.Profile(profile); prof == nil {
				return nil, nil // it is gone, and with it what was on in it
			}
		}
		changed := false
		for _, t := range turns {
			if i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == t.ID }); i >= 0 {
				changed = turnPolicy(&cfg.Policies[i], prof, t.On) || changed
			}
		}
		if !changed {
			return nil, nil
		}
		return cfg, nil
	})
	return err
}

// SetZone says in which time zone the device is (mobile).
func (d *Daemon) SetZone(z *time.Location) {
	d.eng.SetZone(z)
	if d.ext != nil {
		d.ext.Host.SetZone(z)
	}
}

// clockWatch is how far the clock was followed.
type clockWatch struct {
	from  time.Time // what is due until then was done
	last  time.Time // the last look
	since time.Time // it slept until then; zero: it did not
	woke  bool

	dueTurns
}

// dueTurns are policies to turn on or off that could not be saved yet: they are tried
// again.
type dueTurns struct {
	turns   []decide.Turn
	profile int
	again   time.Time
}

// wait adds turns to those that are not done. The newer one counts.
func (w *dueTurns) wait(turns []decide.Turn, profile int) {
	if len(turns) == 0 {
		return
	}
	if profile == w.profile {
		w.turns = slices.DeleteFunc(w.turns, func(o decide.Turn) bool {
			return slices.ContainsFunc(turns, func(t decide.Turn) bool { return t.ID == o.ID })
		})
	} else {
		w.turns = nil // of a profile that does not run any more
	}
	w.turns, w.profile, w.again = append(w.turns, turns...), profile, time.Time{}
}

// look says what time went by, once it can be told what it means. All times are of
// the wall clock, which goes on in sleep.
func (w *clockWatch) look(now time.Time, looking bool) (from, to time.Time, ok bool) {
	now = now.Round(0)
	gap := now.Sub(w.last.Round(0))
	w.last = now
	if w.woke = gap >= clockSlept; w.woke {
		w.since = now
	}
	if !w.since.IsZero() {
		if been := now.Sub(w.since); been >= 0 && (been < clockSettles || looking && been < clockWaits) {
			return from, to, false
		}
		w.since = time.Time{}
	}
	if back := w.from.Sub(now); back > 0 && back < clockBack {
		return from, to, false // the clock was corrected: what was done is not done again
	}
	from, w.from = w.from, now
	return from, now, true
}

// zoneFile is the file in which macOS and Linux have the time zone. Go reads it
// only once.
type zoneFile struct{ was string }

// read gives the zone if it is another one than before; nil: it is not.
func (f *zoneFile) read() *time.Location {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil
	}
	if _, set := os.LookupEnv("TZ"); set {
		return nil
	}
	b, err := os.ReadFile("/etc/localtime")
	if err != nil || string(b) == f.was {
		return nil
	}
	f.was = string(b)
	z, err := time.LoadLocationFromTZData("Local", b)
	if err != nil {
		return nil
	}
	return z
}
