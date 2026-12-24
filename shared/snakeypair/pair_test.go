package snakeypair

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeyconf"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func wait(t *testing.T, o WaitOptions, add AddDevice) *Waiting {
	t.Helper()
	o.Listen, o.Enter = "127.0.0.1:0", true
	w, err := WaitForDevice(o, add)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Cancel(); w.Wait() })
	return w
}

// Both sides call themselves and each other what the options say.
func TestNames(t *testing.T) {
	w := wait(t, WaitOptions{Self: "router"}, func(pair.Device, string) (string, string, func(), error) {
		return "", "", nil, errors.New("the list is full")
	})
	j, err := Join(context.Background(), w.Addr().String(), JoinOptions{Name: "r2", Enter: true, Self: "router"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.Answer(Verdict{Entered: w.Status().Enter})
	if want := "the server did not add this router: the router could not add the device: the list is full"; err == nil || err.Error() != want {
		t.Errorf("got %v, want %s", err, want)
	}
}

// Without undo the device stays, and the state names it.
func TestDeviceGoesAway(t *testing.T) {
	for _, undoes := range []bool{false, true} {
		var conn net.Conn
		undone := false
		w := wait(t, WaitOptions{}, func(d pair.Device, _ string) (string, string, func(), error) {
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close() // a reset, so that the invite cannot be sent
			time.Sleep(200 * time.Millisecond)
			if undoes {
				return d.Name, "invite", func() { undone = true }, nil
			}
			return d.Name, "invite", nil, nil
		})
		j, err := Join(context.Background(), w.Addr().String(), JoinOptions{Name: "phone", Enter: true,
			Dial: func(ctx context.Context, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				conn = c
				return c, err
			}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := j.Answer(Verdict{Entered: w.Status().Enter}); err == nil {
			t.Fatal("paired over a closed connection")
		}
		w.Wait()
		st := w.Status()
		if st.State != StateFailed || undone != undoes || (st.Device == "phone") == undoes || strings.HasPrefix(st.Error, "phone was added") == undoes {
			t.Errorf("undo %v: undone %v, %+v", undoes, undone, st)
		}
	}
}

// What a device joins with is what it hands over.
func TestJoinedConf(t *testing.T) {
	server, err := snakeyconf.NewKeys("server")
	if err != nil {
		t.Fatal(err)
	}
	inv := snakeyconf.Invite{Version: 1, ServerPin: server.Pin, MambaKey: server.MambaPub,
		Endpoints: snakeyconf.Endpoints{KraitMeet: "https://meet.example.org", KraitRoom: strings.Repeat("ab", 32), Partial: true, Order: []string{"krait"}}}
	var got pair.Device
	w := wait(t, WaitOptions{}, func(d pair.Device, _ string) (string, string, func(), error) {
		got = d
		return "listed", inv.String(), nil, nil
	})
	j, err := Join(context.Background(), w.Addr().String(), JoinOptions{Name: "r2", Enter: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := j.Answer(Verdict{Entered: w.Status().Enter})
	if err != nil {
		t.Fatal(err)
	}
	if p.Listed != "listed" || p.Conf.Pin != got.Pin || p.Conf.MambaPub() != got.MambaKey || p.Conf.Krait == nil || len(p.Conf.Transports) != 0 {
		t.Errorf("%+v from %+v", p.Conf, got)
	}
}

// A side that accepts and says nothing ends the call with its context.
func TestSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Join(ctx, ln.Addr().String(), JoinOptions{Name: "r2"}); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
		t.Errorf("got %v", err)
	}
	if _, err := Targets("  "); !errors.Is(err, ErrNoTarget) {
		t.Errorf("no target: %v", err)
	}
}

// An address that never answers the dial is told as such, not as a server
// that is slow to answer.
func TestUnreachable(t *testing.T) {
	_, err := Join(t.Context(), "192.0.2.1:7445", JoinOptions{Name: "phone", Enter: true, Dial: func(context.Context, string) (net.Conn, error) {
		return nil, os.ErrDeadlineExceeded
	}})
	if err == nil || !strings.Contains(err.Error(), "cannot reach the server") {
		t.Fatal(err)
	}
}

// A search ends in time when its sending is held up, and those held up do
// not pile up.
func TestSearchHeldUp(t *testing.T) {
	oldBrowse, oldWait := browse, sendWait
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	defer release()
	started := make(chan struct{}, 2*cap(searches))
	browse = func(*pair.Kind, context.Context, time.Duration) ([]pair.Found, error) {
		started <- struct{}{}
		<-hold
		return nil, nil
	}
	sendWait = 10 * time.Millisecond
	defer func() { browse, sendWait = oldBrowse, oldWait }()
	for range cap(searches) + 2 {
		began := time.Now()
		if got := FindNearby(t.Context(), time.Millisecond); got == nil || len(got) != 0 {
			t.Fatalf("got %v, want an empty list", got)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Fatalf("took %v", took)
		}
	}
	for range cap(searches) {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("too few searches under way")
		}
	}
	if len(started) > 0 {
		t.Errorf("more than %d searches under way", cap(searches))
	}
	release()
	for end := time.Now().Add(5 * time.Second); len(searches) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the searches held up did not end")
		}
	}

	sendWait = 10 * time.Second // the answers come at once
	browse = func(k *pair.Kind, _ context.Context, _ time.Duration) ([]pair.Found, error) {
		name := "a server"
		if k == pair.Control {
			name = "a computer"
		}
		return []pair.Found{{Name: name, Addr: netip.MustParseAddrPort("192.0.2.4:7445")}}, nil
	}
	if got := FindNearby(t.Context(), time.Millisecond); len(got) != 1 || got[0] != (Nearby{"a server", "192.0.2.4:7445"}) {
		t.Errorf("servers: %v", got)
	}
	if got := FindComputers(t.Context(), time.Millisecond); len(got) != 1 || got[0].Name != "a computer" {
		t.Errorf("computers: %v", got)
	}
}
