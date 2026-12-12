// snaked is the Snake client's background helper. It runs as root:
// it creates the virtual interface and changes routes.
//
//	snaked [flags]                      run
//	snaked install [-socket-owner uid]  install as a system service and start (macOS)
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
	conf := flag.String("config", "/etc/snake/client.json", "configuration file")
	sock := flag.String("socket", "/var/run/snake.sock", "API socket")
	owner := flag.Int("socket-owner", -1, "user id allowed to use the API socket (default: root only)")
	ifname := flag.String("interface", "", "virtual interface name (default: chosen by the system)")
	flag.Parse()
	log.SetFlags(log.LstdFlags)

	sys, err := platform.Open(*ifname)
	if err != nil {
		log.Fatalf("snaked: %v", err)
	}
	d, err := daemon.Start(*conf, sys, log.Printf)
	if err != nil {
		sys.Close()
		sys.Device().Close()
		log.Fatalf("snaked: %v", err)
	}
	ln, err := daemon.Listen(*sock, *owner)
	if err != nil {
		d.Close()
		log.Fatalf("snaked: %v", err)
	}
	srv := &http.Server{Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	log.Printf("snaked %s: routing through %s, API on %s", daemon.Version, sys.Name(), *sock)

	watch, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	go daemon.WatchSleep(watch, 2*time.Second, 10*time.Second, d.Woke)
	go d.WatchHome(watch)
	go d.WatchNetwork(watch, 3*time.Second)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
	case <-d.Done():
		log.Printf("snaked: the virtual interface stopped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	srv.Shutdown(ctx)
	cancel()
	d.Close()
	os.Remove(*sock)
}
