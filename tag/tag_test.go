//go:build linux || darwin

package tag

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

// The socket is bound before it connects, and Register hears the port
// the connection then really comes from.
func TestRegisterSeesThePort(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		var srv interface{ Close() error }
		var addr string
		got := make(chan int, 1)
		if network == "tcp" {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				got <- c.RemoteAddr().(*net.TCPAddr).Port
				c.Close()
			}()
			srv, addr = l, l.Addr().String()
		} else {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				buf := make([]byte, 16)
				_, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				got <- from.(*net.UDPAddr).Port
			}()
			srv, addr = pc, pc.LocalAddr().String()
		}
		var told struct {
			proto string
			port  int
			dst   netip.AddrPort
			calls int
		}
		ctx := With(context.Background(), Mark{DSCP: 27, Register: func(_ context.Context, proto string, port int, dst netip.AddrPort) error {
			told.proto, told.port, told.dst = proto, port, dst
			told.calls++
			return nil
		}})
		d := net.Dialer{ControlContext: func(ctx context.Context, nw, a string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) { serr = Apply(ctx, nw, a, fd) }); err != nil {
				return err
			}
			return serr
		}}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		c.Write([]byte("x"))
		port := <-got
		c.Close()
		srv.Close()
		if told.calls != 1 || told.proto != network || told.port != port || told.port == 0 || told.dst.String() != addr {
			t.Errorf("%s: registered %+v, the connection came from port %d to %s", network, told, port, addr)
		}
	}
	// No mark: nothing happens.
	if _, ok := From(context.Background()); ok {
		t.Error("a mark out of nowhere")
	}
	if _, ok := From(With(context.Background(), Mark{})); ok {
		t.Error("the empty mark counts as a mark")
	}
}
