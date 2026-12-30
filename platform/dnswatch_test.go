//go:build unix

package platform

import (
	"sync/atomic"
	"testing"
	"time"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

// watchWith runs the watch with a shell script in scutil's place.
func watchWith(t *testing.T, script string, again time.Duration, changed func()) *dnsWatch {
	t.Helper()
	p, a := dnsWatchProgram, dnsWatchAgain
	dnsWatchProgram, dnsWatchAgain = []string{"sh", "-c", script}, again
	w := watchDNS(changed)
	t.Cleanup(func() {
		w.close()
		dnsWatchProgram, dnsWatchAgain = p, a
	})
	return w
}

func TestDNSWatchTells(t *testing.T) {
	var n atomic.Int32
	w := watchWith(t, `read a; read b; read c; [ "$c" = n.watch ] || exit 1
echo 'notification callback (store address = 0x1).'; echo '  changed key [0] = State:/Network/Global/DNS'; exec cat`,
		time.Hour, func() { n.Add(1) })
	eventually(t, "a change told", func() bool { return n.Load() == 3 }) // the start, and two lines
	if !w.tells() {
		t.Fatal("it runs and does not say so")
	}
	w.close()
	if w.tells() {
		t.Fatal("closed, and still telling")
	}
	w.close() // twice does no harm
}

// A scutil that ends is started again later; meanwhile nobody relies on it.
func TestDNSWatchStartsAgain(t *testing.T) {
	var n atomic.Int32
	w := watchWith(t, "read a; read b; read c; exit 0", time.Hour, func() { n.Add(1) })
	eventually(t, "the end noticed", func() bool { return n.Load() == 2 && !w.tells() })
	w.close()

	watchWith(t, "read a; read b; read c; exit 0", time.Millisecond, func() { n.Add(1) })
	eventually(t, "several starts", func() bool { return n.Load() > 8 })
}

func TestDNSWatchWithoutProgram(t *testing.T) {
	p := dnsWatchProgram
	defer func() { dnsWatchProgram = p }()
	dnsWatchProgram = []string{"/nonexistent/scutil"}
	w := watchDNS(func() { t.Error("told of a change") })
	defer w.close()
	time.Sleep(20 * time.Millisecond)
	if w.tells() {
		t.Fatal("telling without a program")
	}
	var none *dnsWatch
	if none.tells() {
		t.Fatal("no watch tells")
	}
	none.close()
}
