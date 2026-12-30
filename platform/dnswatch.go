package platform

import (
	"bufio"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// dnsWatchCommands has scutil tell of changes of the resolvers: of those in
// use and of each network service's, from the network or set by hand.
// (scutil(8), and its "help": n.add key ["pattern"], n.watch.)
const dnsWatchCommands = `n.add State:/Network/Global/DNS
n.add "(State|Setup):/Network/Service/[^/]+/DNS" "pattern"
n.watch
`

// dnsWatchAgain is how long a scutil that ended is left alone.
var dnsWatchAgain = time.Minute

// dnsWatchProgram is replaced by tests.
var dnsWatchProgram = []string{"scutil"}

// dnsWatch is one scutil that waits for changes of the resolvers, which the
// routing socket does not tell of. Waiting costs nothing; asking every few
// seconds started a program each time. When the helper dies its pipe
// closes, and scutil ends with it.
type dnsWatch struct {
	changed func()
	on      atomic.Bool
	quit    chan struct{}
	once    sync.Once
	done    chan struct{}
}

func watchDNS(changed func()) *dnsWatch {
	w := &dnsWatch{changed: changed, quit: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for {
			w.run()
			select {
			case <-w.quit:
				return
			case <-time.After(dnsWatchAgain):
			}
		}
	}()
	return w
}

// tells reports whether changes are being watched.
func (w *dnsWatch) tells() bool { return w != nil && w.on.Load() }

func (w *dnsWatch) close() {
	if w == nil {
		return
	}
	w.once.Do(func() { close(w.quit) })
	<-w.done
}

// run has one scutil watch until it or the watch ends.
func (w *dnsWatch) run() {
	cmd := exec.Command(dnsWatchProgram[0], dnsWatchProgram[1:]...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return
	}
	if cmd.Start() != nil {
		return
	}
	ended := make(chan struct{})
	go func() {
		select {
		case <-w.quit:
			cmd.Process.Kill()
		case <-ended:
		}
	}()
	if _, err := io.WriteString(in, dnsWatchCommands); err == nil {
		w.on.Store(true)
		// What changed before it watched.
		w.changed()
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			// It names each key on a line of its own, at once (SCPrint in
			// configd's SCD.c flushes). Whatever it says is worth a look;
			// WatchNetwork joins the lines.
			w.changed()
		}
		w.on.Store(false)
		w.changed() // so that WatchNetwork goes back to its short pause
	}
	in.Close()
	cmd.Process.Kill()
	cmd.Wait()
	close(ended)
}
