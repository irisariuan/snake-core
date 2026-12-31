package daemon

import (
	"context"
	"os"
	"runtime"
	"time"
)

// Rules that start by the clock (on time(22:00) in version 2 of the rules).

const (
	clockEvery = 2 * time.Second
	// clockSlept: so long between two looks, the device slept. Rules may ask on
	// which network it woke, so they wait for clockSettles, and up to clockWaits
	// while the device looks for that.
	clockSlept   = 10 * time.Second
	clockSettles = 10 * time.Second
	clockWaits   = time.Minute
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
				d.eng.SetZone(z)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		some, looking := d.eng.Timed()
		from, to, ok := w.look(d.eng.Now(), looking)
		if !ok || !some {
			continue
		}
		for _, t := range d.eng.Clock(from, to) {
			if err := d.SetPolicy(t.ID, t.On); err != nil {
				d.logf("a rule that starts by the clock could not turn policy %d on or off: %v", t.ID, err)
			}
		}
	}
}

// SetZone says in which time zone the device is (mobile).
func (d *Daemon) SetZone(z *time.Location) { d.eng.SetZone(z) }

// clockWatch is how far the clock was followed.
type clockWatch struct {
	from  time.Time // what is due until then was done
	last  time.Time // the last look
	since time.Time // it slept until then; zero: it did not
	woke  bool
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
