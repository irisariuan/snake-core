package keepawake

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHoldAndRelease(t *testing.T) {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			t.Skip("no systemd here")
		}
	}
	var l Lock
	if err := l.Hold("Snake test"); err != nil {
		t.Fatal(err)
	}
	if !l.Held() {
		t.Fatal("not held")
	}
	if err := l.Hold("again"); err != nil {
		t.Fatal(err)
	}
	switch runtime.GOOS {
	case "darwin":
		// pmset(1) lists the assertions and who holds them.
		var out []byte
		for i := 0; i < 20; i++ {
			out, _ = exec.Command("pmset", "-g", "assertions").Output()
			if strings.Contains(string(out), "caffeinate") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !strings.Contains(string(out), "caffeinate") {
			t.Errorf("no caffeinate assertion:\n%s", out)
		}
	case "linux":
		out, _ := exec.Command("systemd-inhibit", "--list").Output()
		if !strings.Contains(string(out), "Snake") {
			t.Errorf("no Snake lock:\n%s", out)
		}
	}
	if err := l.Renew("renewed"); err != nil || !l.Held() {
		t.Fatalf("renew: %v, held %v", err, l.Held())
	}
	l.Release()
	if l.Held() {
		t.Fatal("still held")
	}
	l.Release()
}

// A lock whose helper program ends is no longer held, and is taken
// again; an old program's end does not drop a newer lock.
func TestLostLockIsTakenAgain(t *testing.T) {
	var gones []chan struct{}
	holdFn = func(string) (func(), <-chan struct{}, error) {
		g := make(chan struct{})
		gones = append(gones, g)
		return func() {}, g, nil
	}
	defer func() { holdFn = hold }()
	var l Lock
	if err := l.Hold("x"); err != nil {
		t.Fatal(err)
	}
	close(gones[0])
	for i := 0; i < 100 && l.Held(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if l.Held() {
		t.Fatal("a lost lock is still held")
	}
	if err := l.Hold("x"); err != nil || len(gones) != 2 || !l.Held() {
		t.Fatalf("not taken again: %v, %d", err, len(gones))
	}
	l.Release()
	if err := l.Hold("x"); err != nil {
		t.Fatal(err)
	}
	close(gones[1]) // the released one's program ends late
	time.Sleep(50 * time.Millisecond)
	if !l.Held() {
		t.Fatal("an old program's end dropped the new lock")
	}
}
