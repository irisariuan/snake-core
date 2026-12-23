package snakey

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// waitingServer plays a server that waits for a device: it shows its
// icons on got, takes the person's verdict from say, and on a match on
// both sides allows the device's keys and hands over the invite.
func waitingServer(t *testing.T, s *server, say bool) (addr string, icons chan [pair.IconCount]int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	icons = make(chan [pair.IconCount]int, 1)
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
		icons <- ps.Icons
		m, err := ps.Recv()
		if err != nil {
			return
		}
		if !say || m.Type != pair.Match {
			ps.Send(pair.Message{Type: pair.NoMatch, Error: "the icons differ"})
			return
		}
		s.Allow(m.Device.Pin)
		s.AllowMamba(m.Device.Pin, m.Device.MambaKey)
		ps.Send(pair.Message{Type: pair.Match, Name: "listed-" + m.Device.Name, Invite: s.Invite})
	}()
	return ln.Addr().String(), icons
}

// Paired by icons, the tunnel connects over Mamba with the keys it sent.
func TestPairThenConnect(t *testing.T) {
	s := startServer(t)
	addr, icons := waitingServer(t, s, true)
	j, err := snakeypair.Join(context.Background(), snakeypair.Prefix+addr, snakeypair.JoinOptions{Name: "macbook"})
	if err != nil {
		t.Fatal(err)
	}
	server := <-icons
	for i, ic := range j.Icons {
		if ic.N != server[i] || ic.Name != pair.IconName(server[i]) {
			t.Fatalf("icon %d: device %+v, server %d", i, ic, server[i])
		}
	}
	p, err := j.Answer(snakeypair.Verdict{Match: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.Listed != "listed-macbook" || p.Conf.Mamba == nil {
		t.Fatalf("%+v", p)
	}
	p.Conf.Transports = []string{"mamba"}
	tun := open(t, p.Conf)
	if st := tun.Stats(); st.Transport != "mamba" {
		t.Fatalf("connected over %q", st.Transport)
	}
	if _, err := j.Answer(snakeypair.Verdict{Match: true}); err == nil {
		t.Fatal("a second answer went through")
	}
}

func TestPairRefused(t *testing.T) {
	s := startServer(t)
	addr, icons := waitingServer(t, s, false)
	j, err := snakeypair.Join(context.Background(), addr, snakeypair.JoinOptions{Name: "macbook"})
	if err != nil {
		t.Fatal(err)
	}
	<-icons
	if _, err := j.Answer(snakeypair.Verdict{Match: true}); err == nil {
		t.Fatal("got a configuration after the server said no")
	}
	// A no here sends nothing secret and ends it.
	addr, icons = waitingServer(t, s, true)
	j, err = snakeypair.Join(context.Background(), addr, snakeypair.JoinOptions{Name: "macbook"})
	if err != nil {
		t.Fatal(err)
	}
	<-icons
	if _, err := j.Answer(snakeypair.Verdict{}); err == nil {
		t.Fatal("a no gave a configuration")
	}
}

func TestPairTargetsCore(t *testing.T) {
	got, err := snakeypair.Targets("snakey-pair:192.168.50.1:7445,home.example.net:7445")
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if got, _ := snakeypair.Targets("10.0.0.1"); got[0] != "10.0.0.1:7445" {
		t.Fatal(got)
	}
}

// The icons that the waiting side shows, entered on the device: the
// device is added without anyone confirming, and the tunnel connects.
func TestEnterIconsThenConnect(t *testing.T) {
	s := startServer(t)
	undone := false
	w, err := snakeypair.WaitForDevice(snakeypair.WaitOptions{Listen: "127.0.0.1:0", Addrs: []string{"127.0.0.1"}, Enter: true},
		func(d pair.Device, at string) (string, string, func(), error) {
			s.Allow(d.Pin)
			s.AllowMamba(d.Pin, d.MambaKey)
			return "listed-" + d.Name, s.Invite, func() { undone = true }, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	st := w.Status()
	if st.State != snakeypair.StateWaiting || len(st.Enter) != snakeypair.IconCount || st.Enter[0].Name != pair.IconName(st.Enter[0].N) {
		t.Fatalf("%+v", st)
	}
	j, err := snakeypair.Join(context.Background(), st.QR, snakeypair.JoinOptions{Name: "macbook", Enter: true})
	if err != nil {
		t.Fatal(err)
	}
	if !j.Enter || len(j.Icons) != 0 {
		t.Fatalf("not asked for the icons: %+v", j)
	}
	p, err := j.Answer(entered(st.Enter))
	if err != nil {
		t.Fatal(err)
	}
	if p.Listed != "listed-macbook" || p.Conf.Mamba == nil {
		t.Fatalf("%+v", p)
	}
	w.Wait()
	if st := w.Status(); st.State != snakeypair.StateDone || st.Device != "listed-macbook" || undone {
		t.Fatalf("%+v", st)
	}
	p.Conf.Transports = []string{"mamba"}
	open(t, p.Conf)
}

func entered(icons []snakeypair.Icon) snakeypair.Verdict {
	var v snakeypair.Verdict
	for _, i := range icons {
		v.Icons = append(v.Icons, i.N)
	}
	return v
}

func TestWrongIconsEntered(t *testing.T) {
	added := false
	w, err := snakeypair.WaitForDevice(snakeypair.WaitOptions{Listen: "127.0.0.1:0", Addrs: []string{"127.0.0.1"}, Enter: true},
		func(pair.Device, string) (string, string, func(), error) {
			added = true
			return "", "", func() {}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	st := w.Status()
	join := func() *snakeypair.Joining {
		t.Helper()
		j, err := snakeypair.Join(context.Background(), st.QR, snakeypair.JoinOptions{Name: "a", Enter: true})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	// Stopping, or too few icons, is no guess.
	if _, err := join().Answer(snakeypair.Verdict{}); err == nil {
		t.Fatal("nothing entered went through")
	}
	if _, err := join().Answer(snakeypair.Verdict{Icons: []int{1, 2}}); err == nil {
		t.Fatal("two icons went through")
	}
	if got := w.Status().State; got != snakeypair.StateWaiting {
		t.Fatal(got)
	}
	v := entered(st.Enter)
	v.Icons[6] = (v.Icons[6] + 1) % 64
	if _, err := join().Answer(v); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatal(err)
	}
	w.Wait()
	if st := w.Status(); st.State != snakeypair.StateFailed || !strings.Contains(st.Error, "wrong icons") || added {
		t.Fatalf("%+v, added %v", st, added)
	}
}

// A device of an older version waits to be compared, and the person here
// has to choose it: until then the icons can still be entered.
func TestOlderDeviceWaits(t *testing.T) {
	w, err := snakeypair.WaitForDevice(snakeypair.WaitOptions{Listen: "127.0.0.1:0", Addrs: []string{"127.0.0.1"}, Enter: true},
		func(d pair.Device, at string) (string, string, func(), error) { return d.Name, "", func() {}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer w.Cancel()
	if err := w.Answer(true); err == nil {
		t.Fatal("an answer without a device")
	}
	j, err := snakeypair.Join(context.Background(), w.Status().QR, snakeypair.JoinOptions{Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	var st snakeypair.Status
	for end := time.Now().Add(10 * time.Second); st.Older == nil; time.Sleep(10 * time.Millisecond) {
		if st = w.Status(); time.Now().After(end) {
			t.Fatalf("%+v", st)
		}
	}
	if st.State != snakeypair.StateWaiting || !slices.Equal(st.Older.Icons, j.Icons) || len(st.Enter) != snakeypair.IconCount {
		t.Fatalf("%+v", st)
	}
	if err := w.Answer(true); err != nil {
		t.Fatal(err)
	}
	if st := w.Status(); st.State != snakeypair.StateOther || st.Older != nil || !slices.Equal(st.Icons, j.Icons) {
		t.Fatalf("%+v", st)
	}
	j.Answer(snakeypair.Verdict{Match: true}) // the test's invite is empty
	w.Wait()
	if st := w.Status(); st.State != snakeypair.StateDone || st.Device != "old" {
		t.Fatalf("%+v", st)
	}
}
