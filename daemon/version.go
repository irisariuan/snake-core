package daemon

import "github.com/irisariuan/snake-core/internal/buildversion"

// Version is the helper's version, shown by the apps.
//
// Builds can set it with
// -ldflags "-X github.com/irisariuan/snake-core/daemon.Version=..."
// (the phone scripts do, with `git describe --tags --always --dirty`).
// Otherwise it comes from buildversion: what the Mac and Windows helper
// scripts set there, or for a plain `go build` the commit Go records in
// the program. It stays "dev" only when there is neither (go run, go test).
var Version = "dev"

func init() {
	if Version == "dev" {
		if v := buildversion.Get(); v != "" {
			Version = v
		}
	}
}
