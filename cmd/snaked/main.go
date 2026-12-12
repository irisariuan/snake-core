// snaked is the Snake client's background helper. It runs as root (on
// Windows: as the system account): it creates the virtual interface
// and changes routes.
//
//	snaked [flags]                      run
//	snaked install [-socket-owner id]   install as a system service and start (macOS, Windows)
//	snaked uninstall                    stop and remove the service
package main

import (
	"context"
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
)

// options are the run flags.
type options struct {
	conf, sock, owner, ifname string
}

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "install":
			err = install(os.Args[2:])
		case "uninstall":
			err = uninstall(os.Args[2:])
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
		log.Fatalf("snaked: %v", err)
	}
}

// run is the helper itself. It returns when stop is closed or the
// virtual interface stopped. ready, when set, is called once the API
// answers. woke, when set, delivers the system's own "awake again"
// events; without it the helper notices sleep by the clock.
func run(o options, stop <-chan struct{}, ready func(), woke <-chan struct{}) error {
	sys, err := platform.Open(o.ifname)
	if err != nil {
		return err
	}
	d, err := daemon.Start(o.conf, sys, log.Printf)
	if err != nil {
		sys.Close()
		sys.Device().Close()
		return err
	}
	ln, err := daemon.Listen(o.sock, o.owner)
	if err != nil {
		d.Close()
		return err
	}
	srv := &http.Server{Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	log.Printf("snaked %s: routing through %s, API on %s", daemon.Version, sys.Name(), o.sock)
	if ready != nil {
		ready()
	}

	watch, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	if woke == nil {
		go daemon.WatchSleep(watch, 2*time.Second, 10*time.Second, d.Woke)
	} else {
		go func() {
			for {
				select {
				case <-watch.Done():
					return
				case <-woke:
					d.Woke(0)
				}
			}
		}()
	}
	go d.WatchHome(watch)
	go d.WatchNetwork(watch, 3*time.Second)

	select {
	case <-stop:
	case <-d.Done():
		log.Printf("snaked: the virtual interface stopped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	srv.Shutdown(ctx)
	cancel()
	d.Close()
	removeSocket(o.sock)
	return nil
}
