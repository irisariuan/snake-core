package server

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// When this computer's addresses cannot be read, devices reach none of
// them (fail closed), and a later failure keeps the last good list.
func TestOwnAddressesFailClosed(t *testing.T) {
	defer func() { interfaceAddrs = net.InterfaceAddrs }()
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no") }
	s := &Server{}
	if !s.isLocal(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("an unreadable list must count every address as this computer's")
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 50), Mask: net.CIDRMask(24, 32)}}, nil
	}
	s.NetworkChanged()
	if s.isLocal(netip.MustParseAddr("8.8.8.8")) || !s.isLocal(netip.MustParseAddr("192.168.1.50")) {
		t.Fatal("wrong answer with a good list")
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no") }
	s.NetworkChanged()
	if !s.isLocal(netip.MustParseAddr("192.168.1.50")) || s.isLocal(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("a failed read must keep the last good list")
	}
}

// Fill gives a device a new address when its own is the gateway's or
// another device's.
func TestFillFixesClashingAddresses(t *testing.T) {
	c := &config.Server{On: true, Address: "10.98.0.5/24", Devices: []config.ServerDevice{
		{Name: "a", Address: "10.98.0.5"},
		{Name: "b", Address: "10.98.0.7"},
		{Name: "c", Address: "10.98.0.7"},
	}}
	if _, err := Fill(c); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"10.98.0.5": true}
	for _, d := range c.Devices {
		if seen[d.Address] || d.Address == "" {
			t.Fatalf("device %s has %q; devices %+v", d.Name, d.Address, c.Devices)
		}
		seen[d.Address] = true
	}
}

// The tunnel network may not overlap the helper's own or this computer's.
func TestCheckRefusesOverlappingNetworks(t *testing.T) {
	defer func() { interfaceAddrs = net.InterfaceAddrs }()
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(10, 98, 0, 20), Mask: net.CIDRMask(16, 32)}}, nil
	}
	for _, addr := range []string{"198.18.0.1/24", "10.98.0.1/24"} {
		c := &config.Server{On: true, Address: addr}
		if _, err := Fill(c); err == nil {
			if err := Check(c); err == nil {
				t.Errorf("%s was accepted", addr)
			}
		}
	}
}

// A server that could not start because this computer was on its
// tunnel network starts once it is not, and stops when it joins one.
func TestRecheckFollowsOverlap(t *testing.T) {
	w := newWorld(t, nil)
	on := []net.Addr{&net.IPNet{IP: net.IPv4(10, 98, 0, 9), Mask: net.CIDRMask(24, 32)}}
	interfaceAddrs = func() ([]net.Addr, error) { return on, nil }
	w.srv.CheckReady()
	if st := w.srv.Status(); st.Running || !strings.Contains(st.Error, "overlaps") {
		t.Fatalf("still running on an overlapping network: %+v", st)
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	w.srv.CheckReady()
	if st := w.srv.Status(); !st.Running || st.Error != "" {
		t.Fatalf("did not start again: %+v", st)
	}
}

// A configuration that cannot be read leaves the running server as it was,
// and says so until a good one comes.
func TestUnreadableConfiguration(t *testing.T) {
	w := newWorld(t, nil)
	bad := *w.conf
	bad.Routes = []string{"nonsense"}
	if err := w.srv.Apply(&bad); err == nil {
		t.Fatal("accepted")
	}
	if st := w.srv.Status(); !st.Running || !strings.Contains(st.Error, "nonsense") {
		t.Errorf("%+v", st)
	}
	if err := w.srv.Apply(w.conf); err != nil || w.srv.Status().Error != "" {
		t.Errorf("%v, %+v", err, w.srv.Status())
	}
	off := *w.conf
	off.On = false
	w.srv.Apply(&off)
	if err := w.srv.Apply(&bad); err == nil {
		t.Fatal("accepted")
	}
	if st := w.srv.Status(); !st.On || st.Running || st.Error == "" {
		t.Errorf("while off: %+v", st)
	}
}
