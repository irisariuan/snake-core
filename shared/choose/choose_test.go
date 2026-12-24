package choose

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	up := func(rtt, loss, mbps float64) Tunnel {
		return Tunnel{Usable: true, UsableSince: ago(time.Hour), RTT: rtt, Loss: loss, Mbps: mbps}
	}
	fresh := up(10, 0, 0)
	fresh.UsableSince = ago(time.Second)
	unknown := up(10, 0, 0)
	unknown.UsableSince = time.Time{}
	down := Tunnel{RTT: 1, Mbps: 1000}
	order := Rules{Back: true, Hold: time.Minute}
	auto := func(by string) Rules {
		return Rules{By: by, Hold: time.Minute, Margin: 20, Stay: 15 * time.Minute}
	}
	for _, c := range []struct {
		name  string
		t     []Tunnel
		cur   int
		since time.Time
		r     Rules
		want  int
	}{
		{"none", []Tunnel{down, down}, 0, now, order, -1},
		{"none, by latency", []Tunnel{down, down}, 0, now, auto(Latency), -1},
		{"no tunnels", nil, -1, now, auto(Latency), -1},
		{"the first usable", []Tunnel{down, up(9, 0, 0), up(1, 0, 0)}, -1, now, order, 1},
		{"left at once", []Tunnel{down, fresh}, 0, now, order, 1},
		{"back", []Tunnel{up(9, 0, 0), up(1, 0, 0)}, 1, now, order, 0},
		{"back only after a while", []Tunnel{fresh, up(1, 0, 0)}, 1, now, order, 1},
		{"back needs to know since when", []Tunnel{unknown, up(1, 0, 0)}, 1, now, order, 1},
		{"not back", []Tunnel{up(9, 0, 0), up(1, 0, 0)}, 1, now, Rules{Hold: time.Minute}, 1},
		{"the fastest", []Tunnel{up(9, 0, 0), up(1, 0, 0)}, -1, now, auto(Latency), 1},
		{"loss counts", []Tunnel{up(9, 0, 0), up(5, 0.5, 0)}, -1, now, auto(Latency), 0},
		{"nothing measured", []Tunnel{down, up(0, 0, 0), up(0, 0, 0)}, -1, now, auto(Latency), 1},
		{"nothing measured, stays", []Tunnel{up(0, 0, 0), up(0, 0, 0)}, 1, ago(time.Hour), auto(Latency), 1},
		{"the one in use is not measured", []Tunnel{up(1, 0, 0), up(0, 0, 0)}, 1, ago(time.Hour), auto(Latency), 1},
		{"much better", []Tunnel{up(10, 0, 0), up(8, 0, 0)}, 0, ago(time.Hour), auto(Latency), 1},
		{"a little better", []Tunnel{up(10, 0, 0), up(8.1, 0, 0)}, 0, ago(time.Hour), auto(Latency), 0},
		{"too soon", []Tunnel{up(10, 0, 0), up(1, 0, 0)}, 0, ago(time.Minute), auto(Latency), 0},
		{"not long usable", []Tunnel{up(100, 0, 0), fresh}, 0, ago(time.Hour), auto(Latency), 0},
		{"speed", []Tunnel{up(1, 0, 50), up(90, 0, 100)}, -1, now, auto(Speed), 1},
		{"speed of one not known", []Tunnel{up(1, 0, 0), up(90, 0, 100)}, -1, now, auto(Speed), 1},
		{"balanced", []Tunnel{up(10, 0, 20), up(20, 0, 100)}, -1, now, auto(Balanced), 1},
		{"balanced without a round trip", []Tunnel{up(0, 0, 100), up(20, 0, 1)}, -1, now, auto(Balanced), 1},
		{"balanced, nothing measured", []Tunnel{up(0, 0, 0), up(0, 0, 0)}, -1, now, auto(Balanced), 0},
	} {
		if got, _ := Next(c.t, c.cur, c.since, c.r, now); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
