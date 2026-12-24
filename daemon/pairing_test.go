package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// Phones build a new handler for every call (mobile.Core.Call): the
// answer must still find the pairing the join started.
func TestPairAnswerReachesJoinAcrossHandlers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	off, err := NewOffline(path, NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	said := make(chan pair.Message, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		ps, err := pair.Accept(conn)
		if err != nil {
			return
		}
		m, _ := ps.Recv()
		said <- m
	}()
	call := func(method, path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		off.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(b)))
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// An app from before the coloured icons sends "enter": it compares.
	code, j := call("POST", "/v1/snakey/pair/join", map[string]any{"where": ln.Addr().String(), "name": "phone", "enter": true})
	if code != http.StatusOK || len(j["icons"].([]any)) != pair.IconCount {
		t.Fatal(code, j)
	}
	code, a := call("POST", "/v1/snakey/pair/join/"+j["id"].(string)+"/answer", map[string]bool{"match": false})
	if code != http.StatusOK || a["error"] == nil {
		t.Fatal("answer:", code, a)
	}
	if m := <-said; m.Type != pair.NoMatch {
		t.Fatalf("server got %+v", m)
	}
	// Used up: a second answer finds nothing.
	if code, _ := call("POST", "/v1/snakey/pair/join/"+j["id"].(string)+"/answer", map[string]bool{"match": false}); code != http.StatusNotFound {
		t.Fatal("second answer:", code)
	}
}

// directSys records the connections opened through the real network.
type directSys struct {
	fakeSys
	dialled chan netip.AddrPort
}

func (s directSys) DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	s.dialled <- dst
	return s.fakeSys.DialDirect(ctx, network, dst)
}

// A routing daemon opens the pairing connection outside its capture; a
// name its resolver does not know is still dialled the plain way.
func TestPairDialGoesDirect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	sys := directSys{dialled: make(chan netip.AddrPort, 4)}
	d := &Daemon{sys: sys}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.pairDial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := <-sys.dialled; got.String() != ln.Addr().String() {
		t.Fatalf("dialled %v", got)
	}
	// A stand-in: looking the name up would ask the real network.
	old, plain := plainDial, ""
	plainDial = func(_ context.Context, network, addr string) (net.Conn, error) {
		plain = network + " " + addr
		return nil, errors.New("no such name")
	}
	defer func() { plainDial = old }()
	if _, err = d.pairDial(ctx, "snake-test.local:7445"); err == nil || plain != "tcp snake-test.local:7445" {
		t.Fatalf("a .local name was not dialled the plain way: %q, %v", plain, err)
	}
	select {
	case got := <-sys.dialled:
		t.Fatalf("a .local name went through DialDirect: %v", got)
	default:
	}
}

// Nobody answers: the pairing is dropped and its connection closed, so
// the server is not held until the next join.
func TestUnansweredPairingIsDropped(t *testing.T) {
	was := pairForget
	pairForget = 100 * time.Millisecond
	defer func() { pairForget = was }()
	path := filepath.Join(t.TempDir(), "client.json")
	if err := config.Default().Save(path); err != nil {
		t.Fatal(err)
	}
	off, err := NewOffline(path, NewLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		ps, err := pair.Accept(conn)
		if err != nil {
			return
		}
		_, err = ps.Recv()
		closed <- err
	}()
	b, _ := json.Marshal(map[string]string{"where": ln.Addr().String(), "name": "phone"})
	rec := httptest.NewRecorder()
	off.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/v1/snakey/pair/join", bytes.NewReader(b)))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("the server got a message")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the unanswered pairing kept its connection")
	}
}

func TestPairDialTriesIPv4FirstWithAShare(t *testing.T) {
	old := pairAddrWait
	pairAddrWait = 50 * time.Millisecond
	defer func() { pairAddrWait = old }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	var order []netip.Addr
	dial := func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
		order = append(order, dst.Addr())
		if dst.Addr() != netip.MustParseAddr("127.0.0.1") {
			<-ctx.Done() // a dead route: hangs until its share ends
			return nil, ctx.Err()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, dst.String())
	}
	ips := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dialEach(ctx, ips, port, dial)
	if err != nil {
		t.Fatalf("dial: %v (order %v)", err, order)
	}
	c.Close()
	if len(order) != 2 || !order[0].Is4() || !order[1].Is4() {
		t.Fatalf("want both IPv4 addresses first, got %v", order)
	}
	if time.Since(start) > time.Second {
		t.Fatal("too slow")
	}

}
