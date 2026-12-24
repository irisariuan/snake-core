package mobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/platform"
	"github.com/irisariuan/snake-core/shared/config"
	"golang.zx2c4.com/wireguard/tun"
)

type quietHost struct{ t *testing.T }

func (quietHost) Protect(int32) bool                             { return true }
func (quietHost) App(int32, string, int32, string, int32) string { return "" }
func (quietHost) Gateway() string                                { return "" }
func (quietHost) Resolvers() string                              { return "" }
func (h quietHost) Log(line string)                              { h.t.Log(line) }

// startSys is a phone's interface; markPanics and namePanics are mistakes
// before and after routing began.
type startSys struct {
	dev                    *platform.ChanDevice
	markPanics, namePanics bool
	closed                 int
}

func (s *startSys) Device() tun.Device { return s.dev }
func (s *startSys) Name() string {
	if s.namePanics {
		panic("a mistake")
	}
	return "test0"
}
func (s *startSys) Mark() uint32 {
	if s.markPanics {
		panic("a mistake")
	}
	return 0
}
func (s *startSys) Protect(netip.Addr) error { return nil }
func (s *startSys) Close() error             { s.closed++; return nil }
func (s *startSys) Gateway() netip.Addr      { return netip.Addr{} }
func (s *startSys) App(string, netip.AddrPort, netip.AddrPort) config.App {
	return config.App{}
}
func (s *startSys) DialDirect(context.Context, string, netip.AddrPort) (net.Conn, error) {
	return nil, errors.New("no network")
}

// A start that panics fails, closes the interface and leaves the core
// usable.
func TestStartPanics(t *testing.T) {
	c, err := Open(t.TempDir(), quietHost{t})
	if err != nil {
		t.Fatal(err)
	}
	sys := func() *startSys {
		return &startSys{dev: platform.NewChanDevice("test0", platform.MTU, 16, func([]byte) {})}
	}
	before, after := sys(), sys()
	before.markPanics, after.namePanics = true, true
	for _, s := range []*startSys{before, after} {
		if err := c.start(s, nil); err != daemon.ErrMistake {
			t.Fatalf("got %v", err)
		}
		if c.Running() || s.closed == 0 {
			t.Fatalf("running %v, closed %d times", c.Running(), s.closed)
		}
		for range s.dev.Events() { // ends when the interface is closed
		}
	}
	if err := c.start(sys(), nil); err != nil {
		t.Fatalf("the next start: %v", err)
	}
	c.Stop()
}
