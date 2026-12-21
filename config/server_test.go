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
