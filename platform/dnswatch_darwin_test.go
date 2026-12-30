package platform

import (
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// The Mac's own scutil tells of a service's resolvers that change. Setting
// them needs root; test/e2e-darwin.sh runs this. The service does not exist,
// so nothing uses them.
func TestScutilTellsOfDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var n atomic.Int32
	w := watchDNS(func() { n.Add(1) })
	defer w.close()
	eventually(t, "watching", w.tells)
	time.Sleep(time.Second) // it reads its commands
	before := n.Load()
	const key = "State:/Network/Service/com.ariuan.snake.test/DNS"
	if err := scutil("d.init\nd.add SearchDomains * snake.test\nset " + key + "\n"); err != nil {
		t.Fatal(err)
	}
	defer scutil("remove " + key + "\n")
	eventually(t, "the change told", func() bool { return n.Load() > before })
	if !w.tells() {
		t.Fatal("scutil ended")
	}
}
