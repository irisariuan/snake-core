package config

import "testing"

// Alone, a saved router is looked for (its policies can only be chosen
// once they were seen), but connections wait for that look only when a
// policy or a profile says something about a router.
func TestWatchesRouters(t *testing.T) {
	saved := []Router{{Key: "k"}}
	for name, c := range map[string]struct {
		cfg            Config
		watch, matters bool
	}{
		"alone":              {Config{Mode: ModeIsolated}, false, false},
		"alone, saved":       {Config{Mode: ModeIsolated, Routers: saved}, true, false},
		"connected":          {Config{Mode: ModeConnected}, true, true},
		"via":                {Config{Mode: ModeIsolated, Routers: saved, Policies: []Policy{{Action: ActionVia, Via: "k"}}}, true, true},
		"choice at a router": {Config{Mode: ModeIsolated, Routers: saved, Policies: []Policy{{AtRouters: map[string]Place{"k": {Action: PlaceRouterPolicy, RouterPolicy: "Work"}}}}}, true, true},
		"choice at others":   {Config{Mode: ModeIsolated, Routers: saved, Policies: []Policy{{OtherRouters: Place{Action: PlaceRouterDecides}}}}, true, true},
		"profile":            {Config{Mode: ModeIsolated, Routers: saved, Profiles: []Profile{{Routers: []string{"k"}}}}, true, true},
	} {
		if w, m := c.cfg.WatchesRouters(), c.cfg.RouterMatters(); w != c.watch || m != c.matters {
			t.Errorf("%s: watches %v, matters %v; want %v, %v", name, w, m, c.watch, c.matters)
		}
	}
}
