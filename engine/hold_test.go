package engine

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

// A policy or rule that pretends opens the connection and never answers;
// the others refuse it.
func TestPretend(t *testing.T) {
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "rules", Enabled: true, Tunnels: []string{"tokyo"}, Domains: []string{
			"drop[type=pretend]:cidr:203.0.113.1", "drop:cidr:203.0.113.2"}},
		{ID: 2, Name: "silent", Enabled: true, Action: config.ActionBlock, DropMode: config.DropPretend, Domains: []string{
			"drop[type=reject]:cidr:203.0.113.4"}, CIDRs: []string{"203.0.113.3/32"}},
	}, nil)
	for dst, opens := range map[string]bool{"203.0.113.1:80": true, "203.0.113.2:80": false, "203.0.113.3:80": true, "203.0.113.4:80": false} {
		since := newest(r.e)
		c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort(dst))
		if (err == nil) != opens {
			t.Errorf("%s: %v", dst, err)
		}
		if rec := last(t, r.e, since, dst); rec.Via != "block" || rec.Verdict.Pretend != opens || rec.Error != "" {
			t.Errorf("%s: %+v", dst, rec)
		}
		if err != nil {
			continue
		}
		c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := c.Read(make([]byte, 10)); n > 0 || !timedOut(err) {
			t.Errorf("%s: %d bytes, %v", dst, n, err)
		}
		c.Close()
	}
}

// Reading the site's name does not give a policy that pretends away.
func TestPretendWithServerNames(t *testing.T) {
	for _, mode := range []string{config.DropPretend, ""} {
		r := newRigWith(t, []config.Policy{
			{ID: 1, Name: "silent", Enabled: true, Action: config.ActionBlock, DropMode: mode, AllTraffic: true},
		}, func(c *config.Config) { c.SniffSNI = true })
		for _, dst := range []string{"203.0.113.1:443", "[2001:db8::7]:443", "[2001:db8::7]:80"} {
			opened, refused := make(chan net.Conn, 1), make(chan bool, 1)
			go r.e.tcp(config.App{}, nil, false, netip.MustParseAddrPort(dst), func() (net.Conn, error) {
				a, b := net.Pipe()
				opened <- a
				return b, nil
			}, func() { refused <- true })
			// It waits for a name on port 443 over IPv4, whatever it does then.
			select {
			case c := <-opened:
				if mode == "" && dst != "203.0.113.1:443" {
					t.Errorf("%s: opened", dst)
				}
				c.Close()
			case <-refused:
				if mode != "" {
					t.Errorf("%s: refused", dst)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("hangs")
			}
		}
	}
}

// What was held is let go when a pause begins.
func TestPauseEndsHeld(t *testing.T) {
	r := newRigWith(t, []config.Policy{
		{ID: 1, Name: "silent", Enabled: true, Action: config.ActionBlock, DropMode: config.DropPretend, CIDRs: []string{"203.0.113.3/32"}},
	}, nil)
	c, err := r.tnet.DialTCPAddrPort(netip.MustParseAddrPort("203.0.113.3:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		r.e.held.mu.Lock()
		n := len(r.e.held.list)
		r.e.held.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not held")
		}
	}
	r.e.SetPause(Pause{On: true})
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || timedOut(err) {
		t.Errorf("still held: %v", err)
	}
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestHeldAreBounded(t *testing.T) {
	var h held
	var far []net.Conn
	for range heldMax + 1 {
		a, b := net.Pipe()
		far = append(far, a)
		n := len(far)
		go h.hold(b)
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			h.mu.Lock()
			in := len(h.list) >= min(n, heldMax) && h.list[len(h.list)-1] == b
			h.mu.Unlock()
			if in {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("not held")
			}
		}
	}
	far[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := far[0].Read(make([]byte, 1)); err == nil || timedOut(err) {
		t.Errorf("the oldest is still held: %v", err)
	}
	for _, c := range far {
		c.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		h.mu.Lock()
		n := len(h.list)
		h.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d still held", n)
		}
	}
}
