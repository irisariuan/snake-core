package keepawake

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHoldAndRelease(t *testing.T) {
	var l Lock
	if err := l.Hold("Snake test"); err != nil {
		if runtime.GOOS == "linux" {
			t.Skip(err) // no systemd here
		}
		t.Fatal(err)
	}
	if !l.Held() {
		t.Fatal("not held")
	}
	if err := l.Hold("again"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" {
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
	}
	if runtime.GOOS == "linux" {
		out, _ := exec.Command("systemd-inhibit", "--list").Output()
		if !strings.Contains(string(out), "Snake") {
			t.Errorf("no Snake lock:\n%s", out)
		}
	}
	l.Release()
	if l.Held() {
		t.Fatal("still held")
	}
	l.Release()
}
