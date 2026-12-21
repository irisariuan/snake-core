//go:build linux

package platform

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A server socket and the connections accepted on it carry the mark
// that sends the helper's own packets past the virtual interface.
func TestListenControlMarksServerSockets(t *testing.T) {
	l := &linux{}
	ln, err := (&net.ListenConfig{Control: l.ListenControl}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) {
		t.Skip("setting a socket mark needs CAP_NET_ADMIN")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for name, conn := range map[string]syscall.Conn{"listener": ln.(*net.TCPListener), "accepted": c.(*net.TCPConn)} {
		raw, _ := conn.SyscallConn()
		var got int
		var gerr error
		raw.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
		if gerr != nil || uint32(got) != mark {
			t.Errorf("%s: mark %#x (%v), want %#x", name, got, gerr, mark)
		}
	}
	if l.ListenFollowsNetwork() {
		t.Error("a mark names no interface")
	}
}
