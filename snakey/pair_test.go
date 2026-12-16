package snakey

import (
	"context"
	"net"
	"testing"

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
	j, err := Join(context.Background(), PairPrefix+addr, "macbook", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := <-icons
	for i, ic := range j.Icons {
		if ic.N != server[i] || ic.Name != pair.IconName(server[i]) {
			t.Fatalf("icon %d: device %+v, server %d", i, ic, server[i])
		}
	}
	p, err := j.Answer(true)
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
	if _, err := j.Answer(true); err == nil {
		t.Fatal("a second answer went through")
	}
}

func TestPairRefused(t *testing.T) {
	s := startServer(t)
	addr, icons := waitingServer(t, s, false)
	j, err := Join(context.Background(), addr, "macbook", nil)
	if err != nil {
		t.Fatal(err)
	}
	<-icons
	if _, err := j.Answer(true); err == nil {
		t.Fatal("got a configuration after the server said no")
	}
	// A no here sends nothing secret and ends it.
	addr, icons = waitingServer(t, s, true)
	j, err = Join(context.Background(), addr, "macbook", nil)
	if err != nil {
		t.Fatal(err)
	}
	<-icons
	if _, err := j.Answer(false); err == nil {
		t.Fatal("a no gave a configuration")
	}
}

func TestPairTargetsCore(t *testing.T) {
	got, err := PairTargets("snakey-pair:192.168.50.1:7445,home.example.net:7445")
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if got, _ := PairTargets("10.0.0.1"); got[0] != "10.0.0.1:7445" {
		t.Fatal(got)
	}
}
