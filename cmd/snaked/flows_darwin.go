package main

import (
	"log"
	"os"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/flows"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/procinfo"
)

// flowSocket is where Apple's network extension of the app
// (snake-app/mac/Extension) finds the helper.
const flowSocket = "/var/run/snake-flows.sock"

// serveFlows answers the extension; the result ends that. The helper
// runs without it when the socket cannot be made.
func serveFlows(sw *daemon.Switch) func() {
	ln, err := flows.Listen(flowSocket)
	if err != nil {
		log.Printf("snaked: %v", err)
		return func() {}
	}
	srv := flows.NewServer(func(pid int) config.App {
		a, _ := procinfo.ByPID(pid)
		return a
	})
	srv.Logf = log.Printf
	sw.UseFlows(srv, func() (platform.System, error) { return platform.OpenFlows(srv.App) })
	go srv.Serve(ln)
	return func() {
		ln.Close()
		os.Remove(flowSocket)
	}
}
