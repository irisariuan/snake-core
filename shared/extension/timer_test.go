package extension

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTimerWish(t *testing.T) {
	got, err := Wishes("// @timer Tidy every 10m\n// @timer day every 2d\n// @timer hour every 1h")
	if err != nil || len(got) != 3 || got[0].Door != "timer tidy 10" || got[0].Every != 10 || got[1].Every != 2880 {
		t.Fatalf("%+v %v", got, err)
	}
	for i, want := range []string{"Run by itself every 10 minutes", "Run by itself every 48 hours", "Run by itself every hour"} {
		if s := got[i].Text(false); s != want {
			t.Error(s)
		}
	}
	for line, want := range map[string]string{
		"@timer": "write it as", "@timer a every": "write it as", "@timer a every 4m": "from 5m", "@timer a every 31d": "from 5m",
		"@timer a every m": "from 5m", "@timer a every 10": "from 5m", "@timer a every 10é": "from 5m",
		"@timer a every 5m\n// @timer A every 6m": "twice",
		"@timer a every 5m\n// @timer b every 5m\n// @timer c every 5m\n// @timer d every 5m\n// @timer e every 5m": "4 timers",
	} {
		if _, err := Wishes("// " + line); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", line, err)
		}
	}
}

func TestTimer(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		now := time.Date(2026, 12, 30, 10, 5, 0, 0, time.UTC)
		set := func(at time.Time) {
			h.mu.Lock()
			now = at
			h.mu.Unlock()
			h.download() // as the clock does
		}
		h.now = func() time.Time { return now }
		saves := 0
		h.Load(Kept{}, func() { saves++ })
		s := open("a", "// @timer short every 10m\n// @timer long every 1h\nfunction timer(t) { log(JSON.stringify(t)) }")
		h.Set([]Source{s})
		count := func(name string) (n int) {
			for _, l := range h.Log("a") {
				if strings.Contains(l.Text, `"name":"`+name+`"`) {
					n++
				}
			}
			return n
		}
		calls := func(what string, short, long int) {
			t.Helper()
			until(t, what, func() bool { return count("short") >= short && count("long") >= long })
			until(t, what+": done", func() bool {
				h.mu.Lock()
				defer h.mu.Unlock()
				for _, d := range h.have["a"].loads {
					if d.flying {
						return false
					}
				}
				return true
			})
			if count("short") != short || count("long") != long {
				t.Fatalf("%s: %d and %d, want %d and %d", what, count("short"), count("long"), short, long)
			}
		}
		calls("nothing is routed", 0, 0)
		h.Carry(func(context.Context, Order) (Arrival, error) { t.Error("it asked a site"); return Arrival{}, nil })
		calls("at first", 1, 1)
		if !logged(h, "a", `{"name":"short","hour":10,"minute":5,"weekday":3}`)() {
			t.Error(h.Log("a"))
		}
		set(now.Add(9 * time.Minute))
		calls("too early", 1, 1)
		set(now.Add(time.Minute))
		calls("due", 2, 1)
		set(now.Add(5 * time.Hour)) // it slept
		calls("late", 3, 2)
		if kept := h.Keep().Fetched; len(kept) != 1 || kept["a timer long 60"].IsZero() || saves != 2 {
			t.Errorf("%v, saved %d times", kept, saves)
		}

		h.mu.Lock()
		now = now.Add(-300 * time.Hour) // the clock is set
		h.plan()
		for _, d := range h.have["a"].loads {
			if d.next.Sub(now) > time.Duration(d.Every)*time.Minute {
				t.Errorf("%s comes in %v", d.Name, d.next.Sub(now))
			}
		}
		now = now.Add(300 * time.Hour)
		h.mu.Unlock()
		calls("set back again", 3, 2)
		set(now)
		calls("and looked at", 4, 3)

		// The door is closed, and opened again: the long one keeps its pace.
		s.Open = nil
		h.Set([]Source{s})
		set(now.Add(30 * time.Minute))
		if count("short") != 4 {
			t.Error("called behind a closed door")
		}
		s.Open = []string{"timer short 10", "timer long 60"}
		h.Set([]Source{s})
		calls("open again", 5, 3)
		h.Tidy([]Source{s})
		if len(h.Keep().Fetched) != 1 {
			t.Error("its time is forgotten")
		}
		h.Tidy(nil)
		if len(h.Keep().Fetched) != 0 {
			t.Error("its time is kept")
		}
	})
}

// Extensions are told the time of the device's zone, once it is known.
func TestZone(t *testing.T) {
	onBoth(t, func(t *testing.T, h *Host) {
		h.now = func() time.Time { return time.Date(2026, 12, 30, 20, 5, 0, 0, time.UTC) }
		h.SetZone(time.FixedZone("x", 5*3600+1800))
		h.Load(Kept{}, func() {})
		h.Set([]Source{open("a", "// @timer t every 10m\nfunction timer(t) { log(JSON.stringify(t)) }\nfunction connection(c) { return c.hour == 1 && c.minute == 35 && c.weekday == 4 }")})
		h.Carry(func(context.Context, Order) (Arrival, error) { return Arrival{}, nil })
		until(t, "the timer", logged(h, "a", `{"name":"t","hour":1,"minute":35,"weekday":4}`))
		if v, err := h.Connection("a", Connection{Hour: 20}); err != nil || !v.Yes {
			t.Error(v, err)
		}
	})
}

func TestTestTimer(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	out := h.Test("// @timer Tidy every 10m\nlet n = 0;\nfunction timer(t) { log(t.name, t.hour, t.body === undefined) }", `
test("a", (x) => {
  x.timer({ name: "tidy", hour: 3 });
  equal(x.log, ["tidy 3 true"]);
  throws(() => x.timer({ name: "b" }), "does not ask");
  x.close("timer tidy");
  throws(() => x.timer({ name: "tidy" }), "closed");
})`)
	if out.Err != nil || !out.Tests[0].Passed {
		t.Errorf("%+v %v", out.Tests, out.Err)
	}
}

// The time that counts goes on while the device sleeps: none that is kept is
// one of Go's own clock, which stands still then.
func TestTimerSleep(t *testing.T) {
	h := NewHost(NewLocal(roomy), roomy, nil)
	defer h.Close()
	h.Carry(func(context.Context, Order) (Arrival, error) { return Arrival{}, nil })
	h.Set([]Source{open("a", "// @timer a every 1d\nfunction timer() { log('x') }")})
	until(t, "the first", logged(h, "a", "x"))
	until(t, "the next one", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		d := h.have["a"].loads[0]
		return !d.flying && !d.next.IsZero() && d.next == d.next.Round(0)
	})
}
