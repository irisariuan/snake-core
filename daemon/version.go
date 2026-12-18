package daemon

import "github.com/irisariuan/snake-core/internal/buildversion"

// Version is the helper's version, shown by the apps.
//
// Builds can set it with
// -ldflags "-X github.com/irisariuan/snake-core/daemon.Version=..."
// (the phone scripts do, with `git describe --tags --always --dirty`).
// A plain `go build` (the Mac and Windows helper scripts) sets nothing,
// so it is then read from the commit Go records in the program; it
// stays "dev" only when the program has none (go run, go test).
var Version = "dev"

func init() {
	if Version == "dev" {
		if v := buildversion.Get(); v != "" {
			Version = v
		}
	}
}
