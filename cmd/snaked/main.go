// snaked is the Snake client's background helper. It runs as root (on
// Windows: as the system account): it creates the virtual interface
// and changes routes.
//
//	snaked [flags]                      run
//	snaked install [-socket-owner id]   install as a system service and start (macOS, Windows)
//	snaked uninstall                    stop and remove the service
//	snaked version                      print the version the apps show
//	snaked extension-worker             the process that runs extensions; the helper starts it
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/extension/worker"
)

// options are the run flags.
type options struct {
	conf, sock, owner, ifname string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == worker.Arg {
		os.Exit(worker.Main(os.Args[2:]))
	}
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "install":
			err = install(os.Args[2:])
		case "uninstall":
			err = uninstall(os.Args[2:])
		case "version":
			fmt.Println("snaked", daemon.Version)
		default:
			goto run
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "snaked:", err)
			os.Exit(1)
		}
		return
	}
run:
	var o options
	flag.StringVar(&o.conf, "config", defaultConfig(), "configuration file")
	flag.StringVar(&o.sock, "socket", defaultSocket, "API socket (Windows: named pipe)")
	flag.StringVar(&o.owner, "socket-owner", "", "user allowed to use the API socket: a user id (Windows: a security identifier, S-1-...). Default: root only (Windows: administrators)")
	flag.StringVar(&o.ifname, "interface", "", "virtual interface name (default: chosen by the system)")
	flag.Parse()
	log.SetFlags(log.LstdFlags)
	if w := serviceLog(); w != nil {
		log.SetOutput(w)
	}

	// Started by the system's service manager (Windows), the helper
	// takes its stop and wake signals from there.
	if ran, err := runService(o); ran {
		if err != nil {
			log.Fatalf("snaked: %v", err)
		}
		return
	}
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()
	if err := run(o, stop, nil, nil); err != nil {
		if errors.Is(err, errRestart) {
			// launchd starts a KeepAlive job again when it ends.
			os.Exit(daemon.RestartExitCode)
		}
		log.Fatalf("snaked: %v", err)
	}
}

// errRestart: run ended because the app asked the helper to restart.
// Routing was shut down cleanly; the process now ends with
// daemon.RestartExitCode so the service manager starts it again.
var errRestart = errors.New("restart asked for by the app")

// run is the helper itself. It returns when stop is closed or the
// virtual interface stopped. ready, when set, is called once the API
// answers. woke, when set, delivers the system's own "awake again"
// events, in addition to the sleep the helper notices by the clock.
func run(o options, stop <-chan struct{}, ready func(), woke <-chan struct{}) error {
	began := time.Now()
	// The socket first: the app can connect while routing starts (its
	// requests wait in the socket's queue instead of failing).
	ln, err := daemon.Listen(o.sock, o.owner)
	if err != nil {
		return err
	}
	sw, err := daemon.NewSwitch(o.conf, func() (platform.System, error) { return platform.Open(o.ifname) }, log.Printf)
	if err != nil {
		ln.Close()
		return err
	}
	closeFlows := serveFlows(sw)
	defer closeFlows()
	srv := &http.Server{Handler: sw.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	log.Printf("snaked %s: API on %s, routing %s, ready in %v", daemon.Version, o.sock, map[bool]string{true: "on", false: "stopped"}[sw.Running()], time.Since(began).Round(time.Millisecond))
	if ready != nil {
		ready()
	}

	watch, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	if woke != nil {
		go func() {
			for {
				select {
				case <-watch.Done():
					return
				case <-woke:
					sw.Woke(0)
				}
			}
		}()
	}

	var result error
	select {
	case <-stop:
	case err := <-sw.Failed():
		log.Printf("snaked: %v", err)
	case <-sw.Restarts():
		log.Printf("snaked: restarting, as the app asked")
		result = errRestart
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	srv.Shutdown(ctx)
	cancel()
	sw.Close()
	removeSocket(o.sock)
	return result
}
