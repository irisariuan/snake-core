package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/krait"
	"github.com/irisariuan/snakey-protocol/snakey/krait/meet"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/snakey"
)

// meeting runs a meeting point and a STUN server on this machine.
func meeting(t *testing.T) (url, stun string) {
	t.Helper()
	m := httptest.NewServer(meet.Handler())
	t.Cleanup(m.Close)
	s, err := krait.ListenSTUN("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return m.URL, s.Addr().String()
}

// A server with Krait alone, no port to open and no host: the invite works,
// and the device's traffic passes the engine like any other's.
func TestKraitOnly(t *testing.T) {
	url, stun := meeting(t)
	dst := echo(t) // skips without a LAN address, which Krait needs too
	w := newWorld(t, func(c *config.Server) {
		c.Host, c.NoViper, c.MambaPort, c.Port = "", true, 0, 0
		c.Krait, c.KraitMeet, c.KraitSTUN = true, url, []string{stun}
	})
	for end := time.Now().Add(10 * time.Second); !w.srv.Status().KraitOnline; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not at the meeting point")
		}
	}
	tun := w.join("phone")
	if err := roundTrip(t, tun, dst); err != nil {
		t.Fatal(err)
	}
	st := w.srv.Status()
	if !st.Krait || !meet.ValidRoom(st.KraitRoom) || len(st.Sessions) != 1 || st.Sessions[0].Transport != "krait" {
		t.Errorf("status %+v", st)
	}
	w.mu.Lock()
	seen := strings.Join(w.controls, ",")
	w.mu.Unlock()
	if !strings.Contains(seen, "udp") || !strings.Contains(seen, "tcp") {
		t.Errorf("Control did not see Krait's sockets: %s", seen)
	}
}

func TestKraitSettings(t *testing.T) {
	c := &config.Server{On: true, Host: "h.example", Port: 4443, Krait: true}
	if _, err := Fill(c); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://meet.example.org", "meet.example.org"} {
		if c.KraitMeet = bad; Check(c) == nil {
			t.Errorf("meeting point %q was accepted", bad)
		}
	}
	c.KraitMeet = "https://meet.example.org"
	if err := Check(c); err != nil {
		t.Fatal(err)
	}
	inv, err := Invite(c, c.Host)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := snakey.Import(inv, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(dev.Transports, ","); got != "krait,quic" || dev.MambaPub() == "" {
		t.Errorf("order %s, key %q", got, dev.MambaPub())
	}
	// Switched off, a device that has it lets it go and keeps its key
	// where another protocol needs it.
	c.MambaPort = 7443
	both, _ := Invite(c, c.Host)
	key := dev.MambaPub()
	if _, err := dev.ApplyInvite(both); err != nil || dev.Mamba == nil || dev.MambaPub() != key || dev.Krait.Key != "" {
		t.Fatalf("%v: %+v %+v", err, dev.Mamba, dev.Krait)
	}
	c.Krait = false
	without, _ := Invite(c, c.Host)
	if _, err := dev.ApplyInvite(without); err != nil || dev.Krait != nil || dev.MambaPub() != key {
		t.Fatalf("%v: %+v", err, dev.Krait)
	}
}

// Without a host the invite names Krait alone. A device paired nearby
// knows an address for the other protocols and keeps it; one set up over
// Krait follows the server to another meeting point.
func TestKraitWithoutHost(t *testing.T) {
	url, stun := meeting(t)
	w := newWorld(t, func(c *config.Server) {
		c.Host, c.MambaPort = "", freePort(t)
		c.Krait, c.KraitMeet, c.KraitSTUN = true, url, []string{stun}
	})
	near, err := Invite(w.conf, "192.168.1.2")
	if err != nil {
		t.Fatal(err)
	}
	paired, err := snakey.Import(near, "tablet")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(paired.Transports, ",")
	phone, err := snakey.Import(w.srv.Status().Invite, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(phone.Offered(), ","); got != "krait" || len(phone.Transports) != 0 {
		t.Errorf("the invite offers %s, order %v", got, phone.Transports)
	}
	if changed, err := paired.ApplyInvite(w.srv.Status().Invite); err != nil || changed {
		t.Errorf("a device paired nearby was changed (%v): %s, had %s", err, strings.Join(paired.Transports, ","), all)
	}

	other, _ := meeting(t)
	c := *w.conf
	c.KraitMeet, c.MambaKey, c.KnockKey = other, "", ""
	if _, err := Fill(&c); err != nil { // new keys
		t.Fatal(err)
	}
	if err := w.srv.Apply(&c); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*snakey.Conf{paired, phone} {
		if changed, err := d.ApplyInvite(w.srv.Status().Invite); err != nil || !changed || d.Krait.Meet != other {
			t.Errorf("%s did not follow the server (%v)", d.Name, err)
		}
	}
	if near, err = Invite(&c, "192.168.1.2"); err != nil {
		t.Fatal(err)
	}
	if changed, err := paired.ApplyInvite(near); err != nil || changed {
		t.Errorf("the paired device's other protocols did not get the new keys (%v)", err)
	}
	if got := strings.Join(paired.Transports, ","); got != all {
		t.Errorf("the paired device has %s, had %s", got, all)
	}
	// The server gets a host: the device that knew only Krait has the
	// others now, and nothing holds it to Krait.
	if _, err := phone.ApplyInvite(near); err != nil || phone.Mamba == nil || phone.QUIC == nil || phone.Krait == nil || len(phone.Transports) != 0 {
		t.Errorf("%v: order %v, offered %v", err, phone.Transports, phone.Offered())
	}
}
