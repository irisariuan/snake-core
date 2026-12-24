package config

import (
	"path/filepath"
	"testing"
)

func TestDeviceRule(t *testing.T) {
	r, err := ParseApp("device:Phone")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Match(App{Device: "phone"}) || r.Match(App{Device: "tablet"}) {
		t.Error("device:Phone should match the device phone only, ignoring case")
	}
	if r.Match(App{Path: "/usr/bin/phone"}) {
		t.Error("a device rule matched a program")
	}
	g, _ := ParseApp("device:*pad*")
	if !g.Match(App{Device: "My iPad"}) {
		t.Error("device:*pad* should match My iPad")
	}
	for _, name := range []string{"phone", "name:phone", "where:~phone"} {
		r, _ := ParseApp(name)
		if r.Match(App{Device: "phone"}) {
			t.Errorf("%s matched a device", name)
		}
	}
	for _, bad := range []string{"device:", "children:device:phone"} {
		if _, err := ParseApp(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if !(App{Device: "phone"}).Known() {
		t.Error("a device is a known app")
	}
}

func TestServerFile(t *testing.T) {
	dir := t.TempDir()
	path := ServerPath(filepath.Join(dir, "config.json"))
	if s, err := LoadServer(path); err != nil || s != nil {
		t.Fatalf("missing file = %v, %v; want no server", s, err)
	}
	s := &Server{On: true, Cert: "C", Key: "K", KnockKey: "N", MambaKey: "M", Devices: []ServerDevice{{Name: " phone ", Pin: "p"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.Devices[0].Name != "phone" {
		t.Errorf("name %q not trimmed", s.Devices[0].Name)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadServer(path)
	if err != nil || got == nil || got.MambaKey != "M" {
		t.Fatalf("loaded %+v, %v", got, err)
	}
	pub := got.Public()
	if pub.Key != "" || pub.KnockKey != "" || pub.MambaKey != "" || pub.Cert != "C" {
		t.Errorf("public %+v", pub)
	}
	pub.KeepSecrets(got)
	if pub.Key != "K" || pub.KnockKey != "N" || pub.MambaKey != "M" {
		t.Errorf("kept %+v", pub)
	}
	for _, bad := range []Server{
		{Address: "10.98.0.0/24"},
		{Address: "fd00::1/64"},
		{Address: "10.98.0.1/8"},
		{Routes: []string{"nope"}},
		{Devices: []ServerDevice{{Name: ""}}},
		{Devices: []ServerDevice{{Name: "a"}, {Name: "A"}}},
		{Devices: []ServerDevice{{Name: "a", Address: "x"}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v validated", bad)
		}
	}
}

func TestGatewayValidate(t *testing.T) {
	ok := &Server{Devices: []ServerDevice{{Name: "Phone", Pin: "x"}},
		Gateway: Gateway{On: true, Interface: " eth0.10 ", Devices: []GatewayDevice{{Name: " TV ", Address: "192.168.1.50"}}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Gateway.Interface != "eth0.10" || ok.Gateway.Devices[0].Name != "TV" {
		t.Fatalf("not trimmed: %+v", ok.Gateway)
	}
	win := &Server{Gateway: Gateway{Interface: "Ethernet 2"}}
	if err := win.Validate(); err != nil {
		t.Errorf("a Windows interface name: %v", err)
	}
	for name, g := range map[string]Gateway{
		"name of a server device": {Devices: []GatewayDevice{{Name: "phone", Address: "192.168.1.5"}}},
		"no name":                 {Devices: []GatewayDevice{{Address: "192.168.1.5"}}},
		"IPv6 address":            {Devices: []GatewayDevice{{Name: "TV", Address: "fd00::5"}}},
		"two with one address":    {Devices: []GatewayDevice{{Name: "TV", Address: "192.168.1.5"}, {Name: "Box", Address: "192.168.1.5"}}},
		"two with one name":       {Devices: []GatewayDevice{{Name: "TV", Address: "192.168.1.5"}, {Name: "tv", Address: "192.168.1.6"}}},
		"bad interface":           {Interface: "eth0/1"},
		"tab in interface":        {Interface: "eth\t0"},
	} {
		s := &Server{Devices: []ServerDevice{{Name: "Phone", Pin: "x"}}, Gateway: g}
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpenVPNNetworkOverlaps(t *testing.T) {
	for net, ok := range map[string]bool{"10.99.0.0/24": true, "198.18.0.0/24": false, "10.98.0.0/16": false, "192.168.5.0/24": false} {
		s := Server{OpenVPN: OpenVPN{Network: net}, Gateway: Gateway{Devices: []GatewayDevice{{Name: "tv", Address: "192.168.5.9"}}}}
		if err := s.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", net, err)
		}
	}
}
