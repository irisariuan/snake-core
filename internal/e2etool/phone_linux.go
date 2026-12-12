//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/irisariuan/snake-core/mobile"
	"github.com/irisariuan/snake-core/platform"
	"golang.org/x/sys/unix"
)

// phone stands in for a phone app around the core (package mobile), on
// Linux: it makes the virtual interface and its routes the way the
// phone's system would, hands only the interface's descriptor to the
// core, and answers the core's questions.
//
//	e2etool phone <dir> <api socket> <gateway> <resolvers> <app id>
//
// The local API is served on the socket; POST /stop and /start switch
// routing off and on, as the app's switch does.
func phone(dir, sock, gateway, resolvers, app string) {
	h := &phoneHost{gateway: gateway, resolvers: resolvers, app: app}
	core, err := mobile.Open(dir, h)
	must(err)
	var sys platform.System
	start := func() error {
		var err error
		// platform.Open is used only as "the system": interface,
		// addresses, routes that spare marked sockets.
		if sys, err = platform.Open("snake0"); err != nil {
			return err
		}
		f := sys.Device().(interface{ File() *os.File }).File()
		fd, err := unix.Dup(int(f.Fd()))
		if err != nil {
			return err
		}
		return core.Start(int32(fd))
	}
	stop := func() {
		core.Stop()
		if sys != nil {
			sys.Close()
			sys.Device().Close()
			sys = nil
		}
	}
	must(start())
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	must(err)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stop":
			stop()
			fmt.Fprintln(w, "stopped")
			return
		case "/start":
			if err := start(); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			fmt.Fprintln(w, "started")
			return
		}
		body, _ := io.ReadAll(r.Body)
		resp := core.Call(r.Method, r.URL.Path, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.Status)
		w.Write(resp.Body)
	}))
	fmt.Println("ready", mobile.TunSetup())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	stop()
	os.Remove(sock)
}

type phoneHost struct{ gateway, resolvers, app string }

// Protect: the routes platform.Open made spare sockets with its mark.
func (h *phoneHost) Protect(fd int32) bool {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x736e) == nil
}

func (h *phoneHost) App(protocol int32, srcIP string, srcPort int32, dstIP string, dstPort int32) string {
	return h.app
}
func (h *phoneHost) Gateway() string   { return h.gateway }
func (h *phoneHost) Resolvers() string { return h.resolvers }
func (h *phoneHost) Log(line string)   { fmt.Println(line) }
