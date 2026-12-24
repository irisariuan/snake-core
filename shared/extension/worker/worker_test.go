package worker

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
)

const probe = "probe"

// TestMain is the worker too, as main is in a program that uses it.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == Arg {
		if len(os.Args) > 2 && strings.HasPrefix(os.Args[2], probe) {
			os.Exit(escape(strings.TrimPrefix(os.Args[2], probe)))
		}
		os.Exit(Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// escape is a worker that a script has taken over: it says what it still can
// do. what has the port of a listener and a file that anyone may read and
// write, with | between them.
func escape(what string) int {
	port, file, _ := strings.Cut(what, "|")
	if err := drop(); err != nil {
		fmt.Print("could not drop: ", err)
		return 1
	}
	try := func(name string, f func() error) {
		if f() == nil {
			fmt.Println(name)
		}
	}
	try("reads a file", func() error { _, err := os.ReadFile(file); return err })
	try("writes a file", func() error { return os.WriteFile(file, []byte("x"), 0o666) })
	try("makes a file", func() error { return os.WriteFile(file+".new", nil, 0o600) })
	try("lists files", func() error { _, err := os.ReadDir(os.TempDir()); return err })
	try("starts a program", func() error {
		self, _ := os.Executable()
		return exec.Command(self, Arg, "nothing").Start()
	})
	try("connects", func() error {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		if err == nil {
			c.Close()
		}
		return err
	})
	fmt.Println(finished)
	return 0
}

const finished = "is finished"

type locked struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *locked) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(b)
}

func (l *locked) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestAnswers(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log locked
	h := extension.NewHost(New(self, false, &log), extension.Computer, nil)
	defer h.Close()
	h.Set([]extension.Source{{Name: "a", Allowed: true, Code: `function connection(c) { return c.names[0] === "work.example" }`}})
	var v extension.Verdict
	for range 20 { // a slow machine may miss the first
		if v, err = h.Connection("a", extension.Connection{Names: []string{"work.example"}}); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || !v.Yes {
		t.Errorf("%+v %v\n%s", v, err, log.String())
	}
}

func TestNoRights(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := os.CreateTemp("", "worker-test-")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(f.Name())
	os.Chmod(f.Name(), 0o666)
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var log locked
	w, err := start(self, []string{Arg, probe + port + "|" + f.Name()}, &log)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Kill()
	said, _ := io.ReadAll(w.Out)
	t.Logf("still can: %q\n%s", said, log.String())
	lines := strings.Split(strings.TrimSpace(string(said)), "\n")
	if lines[len(lines)-1] != finished {
		t.Fatal("it did not get to the end")
	}
	for _, line := range lines[:len(lines)-1] {
		if !allowed(line) {
			t.Errorf("a worker %s", line)
		}
	}
}
