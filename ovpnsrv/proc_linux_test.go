package ovpnsrv

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// Only the very process in the pid file is ended, never another that
// got its pid later.
func TestKillStaleOnlyThatProcess(t *testing.T) {
	dir := t.TempDir()
	for _, same := range []bool{false, true} {
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		id := procID(cmd.Process.Pid)
		if id == "" {
			t.Fatal("no process identity")
		}
		if !same {
			id = "another " + id
		}
		os.WriteFile(dir+"/openvpn.pid", []byte(strconv.Itoa(cmd.Process.Pid)+"\n"+id+"\n"), 0o600)
		New(Options{Dir: dir})
		select {
		case <-done:
			if !same {
				t.Error("another process was ended")
			}
		case <-time.After(time.Second):
			if same {
				t.Error("the left-over process still runs")
			}
			cmd.Process.Kill()
			<-done
		}
	}
}

// A left-over interface (a helper and its openvpn killed) goes when the
// helper starts, so its address does not block the server.
func TestNewRemovesLeftOverInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := prepareDev(); err != nil {
		t.Skip(err)
	}
	if err := exec.Command("ip", "addr", "add", "10.231.9.1/24", "dev", linuxDev).Run(); err != nil {
		removeDev()
		t.Fatal(err)
	}
	t.Setenv("PATH", "") // without ip(8): the tun is let go
	New(Options{Dir: t.TempDir()})
	if _, err := net.InterfaceByName(linuxDev); err == nil {
		removeDev()
		t.Fatal("left-over interface kept")
	}
}
